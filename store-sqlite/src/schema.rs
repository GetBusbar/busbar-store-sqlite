// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native SQLite schema, empty-origin barrier, and `db_path` location parsing.

use rusqlite::Connection;
use std::path::{Path, PathBuf};

// Physical format v3 (epoch-bearing slot rows); v1 and v2 are refused on open.
pub(crate) const PHYSICAL_VERSION: u32 = 3;
pub(crate) const SLOT_ERA_VERSION: u32 = 2;
pub(crate) const RECEIPT_ERA_VERSION: u32 =
    busbar_plugin_sdk::typed::store::plumbing::RECEIPT_ERA_VERSION;
pub(crate) const RECEIPT_ERA_REFUSAL: &str =
    busbar_plugin_sdk::typed::store::plumbing::RECEIPT_ERA_REFUSAL;

pub(crate) const DDL: &str = "CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL,value BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE records(namespace BLOB NOT NULL CHECK(typeof(namespace)='blob' AND length(namespace)=16),key BLOB NOT NULL CHECK(typeof(key)='blob'),value BLOB NOT NULL CHECK(typeof(value)='blob'),PRIMARY KEY(namespace,key)) WITHOUT ROWID;
CREATE TABLE slots(writer BLOB, slot INTEGER, seq INTEGER, fp BLOB, verdict INTEGER, observed INTEGER, PRIMARY KEY(writer, slot)) WITHOUT ROWID;";

// Legacy `store_revision` table paired with abort triggers to block 1.5.5 binaries from opening native files.
// `physical_format/` is on-disk format, like `DDL`: every existing file is compared with these exact bytes, so an edit
// there (even of whitespace) makes this build refuse the files it wrote before.
const REVISION_BARRIER: &str = include_str!("physical_format/store_revision.sql");

pub(crate) const IDENTITY_KEYS: [&str; 3] = ["dataset", "atomic_domain", "clock_authority"];
const BARRIER_VERBS: [&str; 3] = ["INSERT", "UPDATE", "DELETE"];

pub(crate) const CATALOGUE_BYTES: usize = 1024 * 1024;
pub(crate) const CATALOGUE_MAX_OBJECTS: usize = 256;
/// The `LIMIT` of every catalogue query: one row past the bound, so an oversized catalogue is seen and refused.
pub(crate) const CATALOGUE_LIMIT: i64 = CATALOGUE_MAX_OBJECTS as i64 + 1;

/// SQLite syncs with `F_FULLFSYNC` on macOS only when asked; plain `fsync` there leaves commits in the drive cache.
/// No other platform has the call, and the pragmas change nothing there.
pub(crate) const FULL_FSYNC: &str = "PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;";

/// Sets the journal mode (`MEMORY` or `WAL`). Switching to `WAL` returns `SQLITE_BUSY`
/// immediately without invoking SQLite's busy handler when another connection holds a write
/// transaction, so retry up to `busy_timeout_ms` on busy/locked errors.
pub(crate) fn set_journal_mode(
    c: &Connection,
    memory: bool,
    busy_timeout_ms: u64,
) -> Result<String, Error> {
    if memory {
        return sql(c.query_row("PRAGMA journal_mode=MEMORY", [], |r| r.get(0)));
    }
    let mut waited_ms: u64 = 0;
    let mut pause_ms: u64 = 10;
    loop {
        match c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)) {
            Ok(mode) => return Ok(mode),
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                let remaining_ms = busy_timeout_ms.saturating_sub(waited_ms);
                if remaining_ms == 0 {
                    return Err(Error::Busy(format!("sqlite: {e}")));
                }
                let step_ms = pause_ms.min(remaining_ms);
                std::thread::sleep(std::time::Duration::from_millis(step_ms));
                waited_ms = waited_ms.saturating_add(step_ms);
                pause_ms = (pause_ms * 2).min(100);
            }
            Err(e) => return sql(Err(e)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    Busy(String),
    Unsupported,
    HardLinked,
    Corrupt,
    Bounds,
    Unavailable(String),
    Changed,
}

fn sql<T>(value: rusqlite::Result<T>) -> Result<T, Error> {
    value.map_err(|e| match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            Error::Busy(format!("sqlite: {e}"))
        }
        // SQLite itself failed; anything else (no row, a value of the wrong type) is what the file holds.
        Some(_) => Error::Unavailable(format!("sqlite: {e}")),
        None => Error::Corrupt,
    })
}

struct Object {
    kind: String,
    name: String,
    table: String,
    sql: Option<String>,
}

fn catalogue(c: &Connection) -> Result<Vec<Object>, Error> {
    let mut query = sql(c.prepare(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema \
         WHERE NOT (type IN ('table','index') AND (name GLOB 'sqlite_autoindex_*' OR name GLOB 'sqlite_stat[0-9]*' OR name = 'sqlite_sequence')) \
         ORDER BY type,name LIMIT ?1",
    ))?;
    let mut rows = sql(query.query([CATALOGUE_LIMIT]))?;
    let mut out = Vec::new();
    let mut used = 0usize;
    while let Some(row) = sql(rows.next())? {
        let item = Object {
            kind: sql(row.get(0))?,
            name: sql(row.get(1))?,
            table: sql(row.get(2))?,
            sql: sql(row.get(3))?,
        };
        used = used
            .checked_add(
                item.kind.len()
                    + item.name.len()
                    + item.table.len()
                    + item.sql.as_ref().map_or(0, String::len),
            )
            .ok_or(Error::Bounds)?;
        if used > CATALOGUE_BYTES || out.len() == CATALOGUE_MAX_OBJECTS {
            return Err(Error::Bounds);
        }
        out.push(item);
    }
    Ok(out)
}

pub(crate) fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn guard_sql(table: &str, verb: &str) -> String {
    format!(
        "CREATE TRIGGER {} BEFORE {verb} ON {} BEGIN SELECT RAISE(ABORT,'Busbar legacy source is frozen'); END",
        quoted(&format!(
            "__busbar_freeze_{}_{table}",
            verb.to_ascii_lowercase()
        )),
        quoted(table)
    )
}

pub(crate) fn uninitialized(c: &Connection) -> Result<bool, Error> {
    if !catalogue(c)?.is_empty() {
        return Ok(false);
    }
    let version: i64 = sql(c.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    let application: i64 = sql(c.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
    Ok(version == 0 && application == 0)
}

pub(crate) fn insert_meta(c: &Connection, ids: &[[u8; 16]; 3]) -> rusqlite::Result<()> {
    let format = PHYSICAL_VERSION.to_le_bytes();
    for (key, value) in [
        (IDENTITY_KEYS[0], ids[0].as_slice()),
        (IDENTITY_KEYS[1], ids[1].as_slice()),
        (IDENTITY_KEYS[2], ids[2].as_slice()),
        ("physical_format", format.as_slice()),
    ] {
        c.execute(
            "INSERT INTO meta VALUES(?1,?2)",
            rusqlite::params![key, value],
        )?;
    }
    Ok(())
}

// Ignores `busbar155_*` rollback tables left in place after a 1.5.5 migration.
pub(crate) fn current_schema(c: &Connection) -> Result<bool, Error> {
    let mut catalog = catalogue(c)?;
    catalog.retain(|o| !o.table.starts_with("busbar155_"));
    let mut statements = DDL
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_owned())
        .collect::<Vec<_>>();
    statements.push(REVISION_BARRIER.trim().to_owned());
    for verb in BARRIER_VERBS {
        statements.push(guard_sql("store_revision", verb));
    }
    if catalog.len() != statements.len()
        || catalog
            .iter()
            .any(|o| !o.sql.as_ref().is_some_and(|sql| statements.contains(sql)))
    {
        return Ok(false);
    }
    let count: i64 = sql(c.query_row("SELECT count(*) FROM meta", [], |r| r.get(0)))?;
    if usize::try_from(count).ok() != Some(IDENTITY_KEYS.len() + 2) {
        return Ok(false);
    }
    for key in IDENTITY_KEYS {
        let value: [u8; 16] = sql(c.query_row(
            "SELECT value FROM meta WHERE key=?1 AND typeof(value)='blob' AND length(value)=16",
            [key],
            |r| r.get(0),
        ))?;
        if value == [0; 16] {
            return Err(Error::Corrupt);
        }
    }
    let format: [u8; 4] = sql(c.query_row(
            "SELECT value FROM meta WHERE key='physical_format' AND typeof(value)='blob' AND length(value)=4",
            [],
            |r| r.get(0),
    ))?;
    if format != PHYSICAL_VERSION.to_le_bytes() {
        return Err(Error::Unsupported);
    }
    let tag: Vec<u8> = sql(c.query_row(
        "SELECT value FROM meta WHERE key='empty_origin' AND typeof(value)='blob' AND length(value)=1",
        [],
        |r| r.get(0),
    ))?;
    let source_rows: i64 =
        sql(c.query_row("SELECT count(*) FROM store_revision", [], |r| r.get(0)))?;
    Ok(tag == [1] && source_rows == 0)
}

// Installs `store_revision` with write-abort triggers so 1.5.5 binaries fail on open.
pub(crate) fn install_empty_origin(c: &Connection) -> Result<(), Error> {
    let count: i64 = sql(c.query_row(
        "SELECT count(*) FROM meta WHERE key='empty_origin'",
        [],
        |r| r.get(0),
    ))?;
    if count == 1 {
        return if current_schema(c)? {
            Ok(())
        } else {
            Err(Error::Changed)
        };
    }
    sql(c.execute_batch(REVISION_BARRIER))?;
    for verb in BARRIER_VERBS {
        sql(c.execute_batch(&guard_sql("store_revision", verb)))?;
    }
    sql(c.execute("INSERT INTO meta VALUES('empty_origin',?1)", [&[1u8][..]]))?;
    Ok(())
}

pub(crate) struct Location {
    pub(crate) path: PathBuf,
    pub(crate) create: bool,
}

// Parses plain paths and `file:` URIs without filesystem I/O; returns `(location, is_memory)`.
pub(crate) fn parsed_path(input: &Path) -> Result<(Location, bool), Error> {
    let mut create = true;
    let text = input
        .to_str()
        .filter(|s| !s.contains('\0'))
        .ok_or(Error::Unsupported)?;
    let path = if let Some(uri) = text.strip_prefix("file:") {
        // SQLite ends a URI at its `#` fragment and ignores the fragment.
        let uri = uri.split_once('#').map_or(uri, |(uri, _)| uri);
        let (name, query) = uri.split_once('?').unwrap_or((uri, ""));
        let mut mode = None;
        for parameter in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = parameter.split_once('=').ok_or(Error::Unsupported)?;
            match key {
                "mode" if mode.is_none() => mode = Some(value),
                "cache" if value == "private" => {}
                _ => return Err(Error::Unsupported),
            }
        }
        let name = if let Some(path) = name
            .strip_prefix("//localhost")
            .filter(|p| p.starts_with('/'))
        {
            path
        } else if name.starts_with("//") && !name.starts_with("///") {
            return Err(Error::Unsupported);
        } else {
            name
        };
        if mode == Some("memory") {
            return Ok((
                Location {
                    path: PathBuf::from(":memory:"),
                    create: true,
                },
                true,
            ));
        }
        if !matches!(mode, None | Some("rw" | "rwc")) {
            return Err(Error::Unsupported);
        }
        create = mode != Some("rw");
        let mut decoded = Vec::with_capacity(name.len());
        let source = name.as_bytes();
        let mut at = 0;
        while at < source.len() {
            if source[at] == b'%' {
                if at + 2 >= source.len() {
                    return Err(Error::Unsupported);
                }
                let hex = |b: u8| match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                };
                let byte = hex(source[at + 1])
                    .zip(hex(source[at + 2]))
                    .map(|(a, b)| (a << 4) | b)
                    .ok_or(Error::Unsupported)?;
                if byte == 0 {
                    return Err(Error::Unsupported);
                }
                decoded.push(byte);
                at += 3;
            } else {
                decoded.push(source[at]);
                at += 1;
            }
        }
        PathBuf::from(String::from_utf8(decoded).map_err(|_| Error::Unsupported)?)
    } else {
        input.to_owned()
    };
    // SQLite recognizes the exact special filename after URI decoding, before path resolution.
    if path.as_os_str() == ":memory:" {
        return Ok((Location { path, create: true }, true));
    }
    // `file:` with no name, or a path without a file name, names no file on any host (open could only refuse it).
    if path.as_os_str().is_empty()
        // Path::file_name drops a final separator or "/.". Do not create a
        // different file when the spelling requires a directory.
        || path.to_str().is_none_or(|s| {
            s.contains('\0') || s.ends_with(std::path::is_separator)
                || s.strip_suffix('.').is_some_and(|p| p.ends_with(std::path::is_separator))
        })
        || path.file_name().is_none()
    {
        return Err(Error::Unsupported);
    }
    Ok((Location { path, create }, false))
}

pub(crate) fn configured_path(input: &Path) -> Result<Location, Error> {
    let (location, memory) = parsed_path(input)?;
    if memory {
        return Ok(location);
    }
    let Location { mut path, create } = location;
    // Follow dangling symlinks so creating a new database creates the link target rather than failing EEXIST.
    for _ in 0..40 {
        if path.exists() {
            break;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target =
                    std::fs::read_link(&path).map_err(|e| Error::Unavailable(e.to_string()))?;
                path = if target.is_absolute() {
                    target
                } else {
                    let base = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    base.join(target)
                };
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(Error::Unavailable(e.to_string())),
        }
    }
    if !path.exists()
        && std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Err(Error::Unavailable(
            "too many levels of symbolic links".to_owned(),
        ));
    }
    let path = if path.exists() {
        let canonical = path
            .canonicalize()
            .map_err(|e| Error::Unavailable(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta =
                std::fs::metadata(&canonical).map_err(|e| Error::Unavailable(e.to_string()))?;
            if meta.is_file() && meta.nlink() > 1 {
                return Err(Error::HardLinked);
            }
        }
        canonical
    } else {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        parent
            .canonicalize()
            .map_err(|e| Error::Unavailable(e.to_string()))?
            .join(path.file_name().ok_or(Error::Unsupported)?)
    };
    if path.to_str().is_none() {
        return Err(Error::Unsupported);
    }
    Ok(Location { path, create })
}
