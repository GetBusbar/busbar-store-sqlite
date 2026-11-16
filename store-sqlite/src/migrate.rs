// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §5 for SQLite. [`Migration`] is the door's `migrate` (the settings bag rule).
//! [`run`] is the data step `open` runs first: one marker read on the current path; else the 1.5.5
//! structure check and the recoverable count on a read-only connection, the journal-mode probe
//! (live-writer check and lock in one), then one `BEGIN EXCLUSIVE` transaction: re-detect,
//! recount, native DDL, R0 rows into IMPORT, verify both ways, SUMMARY, the 1.5.5 tables kept as
//! `busbar155_*`, the stub, the marker, COMMIT. A kill before COMMIT leaves the file as it was.

use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};
use busbar_contract::abi::sdk::store::cells::{self, table, Cell, IMPORT_NS};
use busbar_contract::persistence::archive::Hasher;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use crate::v4::{PHYSICAL_VERSION, RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION};

/// SQLite's largest busy timeout (a 32-bit millisecond count).
const MAX_BUSY: u64 = 2_147_483_647;

/// From 1.5.5 the bag keeps what store-sqlite v1.0.6 read: `db_path`, and `busy_timeout_ms` when
/// its typed reading is a whole number (clamped, with a line). Every other key is dropped with one
/// line naming it. Any other `from` is a current bag, echoed.
pub(crate) struct Migration;

impl Migrate for Migration {
    type Kind = busbar_contract::plugin::markers::StoreKind;
    fn migrate(settings: serde_json::Value, from: &str) -> Migrated {
        let serde_json::Value::Object(bag) = settings else {
            return Migrated::unchanged(settings);
        };
        if from != "1.5.5" {
            return Migrated::unchanged(serde_json::Value::Object(bag));
        }
        let (mut kept, mut report) = (serde_json::Map::new(), Vec::new());
        for (key, value) in bag {
            let (keep, line) = match (key.as_str(), value.as_u64()) {
                ("db_path", _) | ("busy_timeout_ms", Some(0..=MAX_BUSY)) => (Some(value), None),
                ("busy_timeout_ms", Some(_)) => (Some(MAX_BUSY.into()), Some(format!("Set busy_timeout_ms to {MAX_BUSY}, the largest busy timeout SQLite accepts."))),
                ("busy_timeout_ms", None) => (None, Some("Removed busy_timeout_ms: busbar 1.5.5 did not read it as a whole number of milliseconds and used its default.".into())),
                ("license_key", _) => (None, Some("Removed obsolete license_key; SQLite does not use this setting.".into())),
                _ => (None, Some(format!("Removed {key}: busbar 1.5.5's SQLite store did not use this setting."))),
            };
            report.extend(line);
            if let Some(value) = keep {
                kept.insert(key, value);
            }
        }
        Migrated::new(serde_json::Value::Object(kept), report, Vec::new())
    }
}

/// What the data step found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm {
    /// `:memory:`: no data step (the ephemeral guard).
    Ephemeral,
    /// No file, an empty file, or v0 with an empty catalog: the plugin's open creates the store.
    Fresh,
    /// The native marker reads this build's format; nothing else was read.
    Current,
    /// The 1.5.5 store was converted in place and committed.
    Migrated,
}

/// Where a test stops, slows or bends the data step; production runs [`Hooks::NONE`]. `busy` is
/// every connection's busy timeout, `tries` and `pause` how often a peer re-detects and probes
/// before LIVE_WRITER, `before_probe` runs between detect and the probe, `fail(step)` stops at a
/// boundary of [`STEPS`], `after_convert` runs once the R0 rows are written, and `skip(tag, i)`
/// leaves source row `i` out.
pub(crate) struct Hooks<'a> {
    pub(crate) busy: Duration,
    pub(crate) tries: u32,
    pub(crate) pause: Duration,
    pub(crate) before_probe: &'a dyn Fn(&Path),
    pub(crate) fail: &'a dyn Fn(&str) -> bool,
    pub(crate) after_convert: &'a dyn Fn(&Connection),
    pub(crate) skip: &'a dyn Fn(u8, u64) -> bool,
}

impl Hooks<'static> {
    /// The §A5 timings: a 10 s busy timeout, every second for 10 s.
    pub(crate) const NONE: Self = Self {
        busy: Duration::from_secs(10),
        tries: 10,
        pause: Duration::from_secs(1),
        before_probe: &|_: &Path| {},
        fail: &|_: &str| false,
        after_convert: &|_: &Connection| {},
        skip: &|_: u8, _: u64| false,
    };
}

/// The names 1.5.5's own drop predicate tests below schema v5 (text E).
const DROPPED_BY_155: &str =
    "usage_counters virtual_keys aws_credentials usage_ledger keys store_meta";

/// The R0 tables read row for row: tag, table, primary key, the columns in R0 order (counters
/// clamped to 0, as 1.5.5 reads them).
const ROWS: [(u8, &str, &str, &str); 6] = [
    (table::KEY, "keys", "id", "id,name,key_group,allowed_pools,labels,enabled,generation_hash,created_at,updated_at,expires_at,deleted_at,revision"),
    (table::CREDENTIAL, "credentials", "id", "id,key_id,kind,slot,public_id,secret,secret_form,created_at,updated_at,expires_at,revoked_at,revoke_reason,revision"),
    (table::REVISION, "store_revision", "id", "revision"),
    (table::DENY, "denylist", "sub", "sub,reason,created_at"),
    (table::METERING, "usage_metering", "bucket,key_id,provider,model", "bucket,key_id,provider,model,key_group_at_use,pricing_version,max(requests,0),max(billable_requests,0),max(tokens_input,0),max(tokens_output,0),max(tokens_cache_read,0),max(tokens_cache_write,0)"),
    (table::AUDIT, "audit_log", "seq", "seq,ts,action,resource,outcome,principal,prev_hash,hash"),
];

/// The 1.5.5 table R0 `tag` counts (`source_rows`).
fn table_of(tag: u8) -> &'static str {
    ROWS.iter()
        .find(|r| r.0 == tag)
        .map_or("usage_windows", |r| r.1)
}

/// 1.5.5's usage rows in read-key order: one USAGE cell per `(bucket_id, window_start)`.
const USAGE: &str = "SELECT bucket_id,window_start,model,max(requests,0),max(billable_requests,0),max(tokens_input,0),max(tokens_output,0),max(tokens_cache_read,0),max(tokens_cache_write,0) FROM usage_windows ORDER BY window_start,bucket_id,model";

const LIVE: &str = "LIVE_WRITER: another process holds this SQLite file open (a running busbar \
    1.5.5 keeps it in WAL mode, idle or not; or a client such as the sqlite3 CLI): stop every \
    1.5.5 instance and close the file's other clients, then start 1.6.0 again; nothing was written";

/// The data step on the file at `path`. `gate` is asked for the count of recoverable credentials
/// before anything is written; its refusal is returned unchanged.
pub(crate) fn run(
    path: &str,
    gate: &mut dyn FnMut(u64) -> Result<(), String>,
    hooks: &Hooks<'_>,
) -> Result<Arm, String> {
    if path == ":memory:" {
        return Ok(Arm::Ephemeral);
    }
    let file = Path::new(path);
    let (mut admitted, mut attempt) = (0, 0);
    loop {
        attempt += 1;
        step(hooks, "detect")?;
        if !std::fs::metadata(file).is_ok_and(|m| m.len() > 0) {
            return Ok(Arm::Fresh);
        }
        // Detect and the count run on a read-only connection, closed before the probe.
        let found = open(file, OpenFlags::SQLITE_OPEN_READ_ONLY, hooks.busy).and_then(|c| {
            match detect(&c)? {
                Some(arm) => Ok(Ok(arm)),
                None => recoverable(&c).map(Err),
            }
        });
        let done = match found {
            Ok(Ok(arm)) => return Ok(arm),
            Ok(Err(n0)) => {
                if n0 > 0 && n0 != admitted {
                    gate(n0)?;
                    admitted = n0;
                }
                (hooks.before_probe)(file);
                step(hooks, "probe")?;
                probe(file, hooks.busy).and_then(|c| transact(c, &mut *gate, admitted, hooks))
            }
            Err(e) => Err(e),
        };
        match done {
            Err(e) if e == LIVE && attempt < hooks.tries => std::thread::sleep(hooks.pause),
            done => return done,
        }
    }
}

fn step(hooks: &Hooks<'_>, at: &str) -> Result<(), String> {
    match (hooks.fail)(at) {
        true => Err(format!(
            "STORE: the 1.5.5 data step was interrupted at `{at}`; nothing was written"
        )),
        false => Ok(()),
    }
}

/// A SQLite error as the step's refusal: BUSY or LOCKED is another holder of the file.
fn store(e: rusqlite::Error) -> String {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => LIVE.to_owned(),
        _ => format!("STORE: the SQLite 1.5.5 data step failed ({e}); nothing was written"),
    }
}

fn verify_text(tag: u8, what: &str) -> String {
    format!("VERIFY: R0 table {tag}: {what}; the 1.5.5 store was left as it was")
}

fn open(file: &Path, flags: OpenFlags, busy: Duration) -> Result<Connection, String> {
    let c = Connection::open_with_flags(file, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX);
    let c = c.map_err(store)?;
    c.busy_timeout(busy).map_err(store)?;
    Ok(c)
}

/// The marker verdict, then the 1.5.5 detect: `Some` for current and fresh, `None` for a 1.5.5
/// store to migrate; every other state refuses with its word, nothing written.
fn detect(c: &Connection) -> Result<Option<Arm>, String> {
    let marker = c.query_row(
        "SELECT value FROM meta WHERE key='physical_format'",
        [],
        |r| {
            let blob = r.get_ref(0)?.as_blob().unwrap_or_default();
            Ok(<[u8; 4]>::try_from(blob).ok().map(u32::from_le_bytes))
        },
    );
    let unsupported = match marker {
        Ok(Some(n)) if n == PHYSICAL_VERSION => return Ok(Some(Arm::Current)),
        Ok(Some(n)) if n > PHYSICAL_VERSION => return Err(format!("NEWER: this store was written by a newer busbar (store format {n}, this build reads {PHYSICAL_VERSION}); start that busbar, or restore the backup taken before it")),
        Ok(Some(n)) if n == RECEIPT_ERA_VERSION => Some((n, RECEIPT_ERA_REFUSAL)),
        Ok(Some(n)) => Some((n, "from a pre-release busbar 1.6 build")),
        Ok(None) => return Err("UNKNOWN: the native marker `meta.physical_format` is not a 4-byte store format; nothing was written".into()),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(rusqlite::Error::SqliteFailure(_, Some(m))) if m.starts_with("no such table") => None,
        Err(e) => return Err(store(e)),
    };
    if let Some((n, why)) = unsupported {
        return Err(format!(
            "UNSUPPORTED: store format {n}, {why}; restore the 1.5.5 backup and upgrade again"
        ));
    }
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(store)?;
    let names: Vec<String> = c
        .prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
        .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
        .map_err(store)?;
    match version {
        0 if names.is_empty() => Ok(Some(Arm::Fresh)),
        6 => {
            let reference = Connection::open_in_memory().and_then(|m| {
                m.execute_batch(include_str!("../tests/fixtures/released-1.0.6.sql"))?;
                structure(&m)
            });
            let (found, reference) = (structure(c).map_err(store)?, reference.map_err(store)?);
            let at = found.iter().zip(&reference).position(|(a, b)| a != b);
            let at = at.unwrap_or(found.len().min(reference.len()));
            match found.get(at).or_else(|| reference.get(at)) {
                None => Ok(None),
                Some((name, _)) => Err(format!("UNKNOWN: this sqlite store says schema v6, but its structure differs from busbar 1.5.5's at `{name}`; nothing was written")),
            }
        }
        1..=4 if names.iter().any(|n| DROPPED_BY_155.split(' ').any(|d| d == n)) => Err(format!(
            "UNSUPPORTED: this sqlite store is schema v{version}, from before busbar 1.5.0. \
             busbar 1.5.5 deletes these tables when it opens the file, and 1.6.0 cannot read \
             them, so 'upgrade to 1.5.5 first' would erase this data. Back up the file now and \
             export what you need with your own tools; then start 1.5.5 on it, or start 1.6.0 \
             on a new store"
        )),
        1..=5 => Err(format!("UNSUPPORTED: sqlite schema v{version} is busbar 1.5.0-1.5.4: start 1.5.5 once on this file, stop it, then start 1.6.0")),
        _ => Err(format!("UNKNOWN: this SQLite file holds no busbar store this build knows (user_version {version}, no native marker); nothing was written")),
    }
}

/// The 1.5.5 structure fingerprint (§A5 sqlite): per object, by type and name, its kind, table and
/// canonical SQL, then the rows of its catalog pragmas.
fn structure(c: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let objects: Vec<(String, String, String, String)> = c
        .prepare("SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema WHERE name NOT LIKE 'sqlite_stat%' ORDER BY type,name")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::with_capacity(objects.len());
    for (kind, name, table, sql) in objects {
        let mut text = format!("{kind} {table} {}", canonical(&sql));
        let pragmas: &[&str] = match kind.as_str() {
            "table" => &["table_xinfo", "foreign_key_list", "index_list"],
            "index" => &["index_xinfo"],
            _ => &[],
        };
        for pragma in pragmas {
            let mut st = c.prepare(&format!("SELECT * FROM pragma_{pragma}(?1)"))?;
            let n = st.column_count();
            let mut rows = st.query([&name])?;
            while let Some(row) = rows.next()? {
                text.push('\n');
                for i in 0..n {
                    let _ = write!(text, "{:?}|", row.get_ref(i)?);
                }
            }
        }
        out.push((name, text));
    }
    Ok(out)
}

/// SQL with comments removed outside quoted tokens, whitespace runs one space, no space next to
/// `( ) , ;`, and a quoted plain identifier written bare (a rename re-quotes the names it rewrites).
fn canonical(sql: &str) -> String {
    let (mut out, mut gap, mut rest) = (String::with_capacity(sql.len()), false, sql);
    while let Some(c) = rest.chars().next() {
        let close = match c {
            '\'' | '"' | '`' => Some(c),
            '[' => Some(']'),
            _ => None,
        };
        let (token, len) = if rest.starts_with("--") {
            (None, rest.find('\n').unwrap_or(rest.len()))
        } else if rest.starts_with("/*") {
            (None, rest[2..].find("*/").map_or(rest.len(), |end| end + 4))
        } else if c.is_whitespace() {
            (None, c.len_utf8())
        } else if let Some(close) = close {
            let end = quoted_end(rest, close);
            let inner = rest[1..end].strip_suffix(close).unwrap_or("");
            let bare = c != '\''
                && inner.starts_with(|f: char| f.is_ascii_alphabetic() || f == '_')
                && inner.chars().all(|f| f.is_ascii_alphanumeric() || f == '_');
            (Some(if bare { inner } else { &rest[..end] }), end)
        } else {
            (Some(&rest[..c.len_utf8()]), c.len_utf8())
        };
        rest = &rest[len..];
        let Some(token) = token else {
            gap = true;
            continue;
        };
        let tight = |s: char| matches!(s, '(' | ')' | ',' | ';');
        if gap && !out.is_empty() && !out.ends_with(tight) && !token.starts_with(tight) {
            out.push(' ');
        }
        gap = false;
        out.push_str(token);
    }
    out
}

/// One past the `close` that ends the quoted token `s` starts with (a doubled quote is an escape,
/// except in `[…]`); the whole of `s` when it is not closed.
fn quoted_end(s: &str, close: char) -> usize {
    let mut at = 1;
    while let Some(i) = s[at..].find(close) {
        let end = at + i + close.len_utf8();
        if close == ']' || !s[end..].starts_with(close) {
            return end;
        }
        at = end + close.len_utf8();
    }
    s.len()
}

/// The 1.5.5 credential rows whose secret is recoverable, in the store's own encoding (§5).
fn recoverable(c: &Connection) -> Result<u64, String> {
    let sql = "SELECT count(*) FROM credentials WHERE secret_form = 'recoverable'";
    c.query_row(sql, [], |r| r.get(0))
        .map(i64::unsigned_abs)
        .map_err(store)
}

/// The journal-mode probe, the live-writer check and lock in one: a running 1.5.5 holds the file
/// in WAL for life, so leaving WAL fails while it runs, idle or not.
fn probe(file: &Path, busy: Duration) -> Result<Connection, String> {
    let c = open(file, OpenFlags::SQLITE_OPEN_READ_WRITE, busy)?;
    let pragma = |sql| {
        c.query_row(sql, [], |r| r.get::<_, String>(0))
            .map_err(store)
    };
    pragma("PRAGMA locking_mode = EXCLUSIVE")?;
    match pragma("PRAGMA journal_mode = DELETE")?.eq_ignore_ascii_case("delete") {
        true => Ok(c),
        false => Err(LIVE.to_owned()),
    }
}

/// The one transaction. Every exit before COMMIT rolls back and closes the migration connection
/// (dropping its EXCLUSIVE lock); the connection never enters WAL.
fn transact(
    mut c: Connection,
    gate: &mut dyn FnMut(u64) -> Result<(), String>,
    admitted: u64,
    hooks: &Hooks<'_>,
) -> Result<Arm, String> {
    step(hooks, "lock")?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Exclusive);
    let tx = tx.map_err(store)?;
    let conn: &Connection = &tx;
    // A peer may have migrated the store between detect and the lock.
    if let Some(arm) = detect(conn)? {
        return Ok(arm);
    }
    step(hooks, "gate")?;
    let n1 = recoverable(conn)?;
    if n1 > 0 && n1 != admitted {
        gate(n1)?;
    }
    step(hooks, "convert")?;
    conn.execute_batch(crate::v4::DDL).map_err(store)?;
    let (emitted, digest) = write(conn, hooks.skip)?;
    (hooks.after_convert)(conn);
    step(hooks, "verify")?;
    let (source, headless) = verify(conn, &emitted)?;
    let mut summary = vec![Cell::Int(6), Cell::Int(i64::from(PHYSICAL_VERSION))];
    for (rows, written) in source.into_iter().zip(emitted).skip(1) {
        let written = i64::try_from(written).unwrap_or(i64::MAX);
        summary.extend([Cell::Int(rows), Cell::Int(written), Cell::Int(0)]);
    }
    summary.extend([Cell::Int(headless), Cell::Int(0), Cell::Blob(&digest)]);
    let (key, value) = (cells::key(table::SUMMARY, &[]), cells::value(&summary));
    let insert = "INSERT INTO records VALUES(?1,?2,?3)";
    conn.execute(insert, params![IMPORT_NS.0.as_slice(), key, value])
        .map_err(store)?;
    step(hooks, "poison")?;
    for name in ROWS
        .map(|r| r.1)
        .into_iter()
        .chain(["usage_windows", "store_meta"])
    {
        let rename = format!("ALTER TABLE {name} RENAME TO busbar155_{name}");
        conn.execute_batch(&rename).map_err(store)?;
    }
    // The stub is this store's empty-origin barrier, as a fresh store has it: 1.5.5's
    // `store_revision` with triggers that abort every write, so 1.5.5's open fails at its seed.
    crate::legacy::native::install_empty_origin(conn).map_err(|e| {
        format!("STORE: the 1.5.5 stub was not written ({e:?}); nothing was written")
    })?;
    step(hooks, "record")?;
    let mut meta = vec![("physical_format", PHYSICAL_VERSION.to_le_bytes().to_vec())];
    for key in ["dataset", "atomic_domain", "clock_authority"] {
        meta.push((key, crate::v4::random()?.to_vec()));
    }
    for (key, value) in meta {
        let insert = conn.execute("INSERT INTO meta VALUES(?1,?2)", params![key, value]);
        insert.map_err(store)?;
    }
    conn.execute_batch("PRAGMA user_version = 7")
        .map_err(store)?;
    step(hooks, "commit")?;
    tx.commit().map_err(store)?;
    Ok(Arm::Migrated)
}

/// Every R0 row the 1.5.5 store reads, in tag order, as `sink(tag, key, value)`; a row for which
/// `skip(tag, index)` answers `true` is left out.
fn convert(
    c: &Connection,
    skip: &dyn Fn(u8, u64) -> bool,
    sink: &mut dyn FnMut(u8, &[u8], &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let (mut key, mut value) = (Vec::new(), Vec::new());
    for (tag, name, pk, columns) in ROWS {
        let width = pk.split(',').count();
        let select = format!("SELECT {pk},{columns} FROM {name} ORDER BY {pk}");
        let mut st = c.prepare(&select).map_err(store)?;
        let n = st.column_count();
        let (mut rows, mut index) = (st.query([]).map_err(store)?, 0);
        while let Some(row) = rows.next().map_err(store)? {
            index += 1;
            if skip(tag, index - 1) {
                continue;
            }
            let mut parts = Vec::with_capacity(n);
            for i in 0..n {
                parts.push(match row.get_ref(i).map_err(store)? {
                    ValueRef::Null => Cell::Null,
                    ValueRef::Integer(v) => Cell::Int(v),
                    ValueRef::Real(v) => Cell::Real(v.to_bits()),
                    ValueRef::Text(t) => Cell::Text(std::str::from_utf8(t).map_err(|_| {
                        format!("UNKNOWN: a TEXT value in the 1.5.5 table `{name}` is not UTF-8; nothing was written")
                    })?),
                    ValueRef::Blob(b) => Cell::Blob(b),
                });
            }
            key.clear();
            key.push(tag);
            cells::encode(&parts[..width], &mut key);
            value.clear();
            cells::encode(&parts[width..], &mut value);
            sink(tag, &key, &value)?;
        }
    }
    let mut st = c.prepare(USAGE).map_err(store)?;
    let (mut rows, mut index, mut open) = (st.query([]).map_err(store)?, 0, Vec::<Window>::new());
    while let Some(row) = rows.next().map_err(store)? {
        index += 1;
        if skip(table::USAGE, index - 1) {
            continue;
        }
        let mut counts = [0; 6];
        for (i, count) in counts.iter_mut().enumerate() {
            *count = row.get(i + 3).map_err(store)?;
        }
        let (bucket, window): (String, i64) =
            (row.get(0).map_err(store)?, row.get(1).map_err(store)?);
        let model: String = row.get(2).map_err(store)?;
        let next = open
            .first()
            .is_some_and(|o: &Window| (o.1, &o.0) != (window, &bucket));
        if next {
            usage_cell(&open, &mut key, &mut value);
            sink(table::USAGE, &key, &value)?;
            open.clear();
        }
        open.push((bucket, window, model, counts));
    }
    if !open.is_empty() {
        usage_cell(&open, &mut key, &mut value);
        sink(table::USAGE, &key, &value)?;
    }
    Ok(())
}

/// One `usage_windows` row: bucket, window, model, then requests, billable_requests and the four
/// token counters.
type Window = (String, i64, String, [i64; 6]);

/// One USAGE cell from the rows of one read key (§4): the `model=''` row is its head (HEADLESS
/// with a zero head without one), every other row a model entry.
fn usage_cell(rows: &[Window], key: &mut Vec<u8>, value: &mut Vec<u8>) {
    let Some(first) = rows.first() else {
        return;
    };
    let head = rows.iter().find(|w| w.2.is_empty());
    let mut cell = vec![
        Cell::Int(if head.is_some() { 0 } else { cells::HEADLESS }),
        Cell::Text(&first.0),
        Cell::Int(first.1),
        Cell::Int(head.map_or(0, |h| h.3[0])),
        Cell::Int(head.map_or(0, |h| h.3[1])),
    ];
    for w in rows.iter().filter(|w| !w.2.is_empty()) {
        cell.push(Cell::Text(&w.2));
        cell.extend(w.3.iter().map(|n| Cell::Int(*n)));
    }
    key.clear();
    key.push(table::USAGE);
    cells::encode(&[Cell::Text(&first.0), Cell::Int(first.1)], key);
    value.clear();
    cells::encode(&cell, value);
}

/// Every R0 row into IMPORT, insert-only (the namespace was created empty in this transaction):
/// the rows written per tag, and the SUMMARY digest over them.
fn write(c: &Connection, skip: &dyn Fn(u8, u64) -> bool) -> Result<([u64; 8], [u8; 32]), String> {
    let (mut emitted, mut hasher) = ([0u64; 8], Hasher::new());
    let insert = "INSERT INTO records VALUES(?1,?2,?3)";
    let mut insert = c.prepare(insert).map_err(store)?;
    convert(c, skip, &mut |tag, key, value| {
        insert
            .execute(params![IMPORT_NS.0.as_slice(), key, value])
            .map_err(store)?;
        for part in [key, value] {
            hasher.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            hasher.update(part);
        }
        emitted[usize::from(tag)] += 1;
        Ok(())
    })?;
    Ok((emitted, hasher.finish()))
}

/// Verify both ways (§A5): every R0 row the source reads is in IMPORT byte for byte; IMPORT holds
/// as many rows as were written; per tag their fold equals the source's row count, and USAGE's
/// head sums equal the source's. Answers `source_rows` per tag and the headless cells.
fn verify(c: &Connection, emitted: &[u64; 8]) -> Result<([i64; 8], i64), String> {
    let lookup = "SELECT value FROM records WHERE namespace=?1 AND key=?2";
    let mut lookup = c.prepare(lookup).map_err(store)?;
    convert(c, &|_, _| false, &mut |tag, key, value| {
        let stored: Option<Vec<u8>> = lookup
            .query_row(params![IMPORT_NS.0.as_slice(), key], |r| r.get(0))
            .optional()
            .map_err(store)?;
        match stored.as_deref() == Some(value) {
            true => Ok(()),
            false => Err(verify_text(tag, "a 1.5.5 row is missing or differs")),
        }
    })?;
    let (mut rows, mut fold, mut heads, mut headless) = ([0u64; 8], [0u64; 8], [0i128; 2], 0);
    let scan = "SELECT key,value FROM records WHERE namespace=?1";
    let mut scan = c.prepare(scan).map_err(store)?;
    let mut all = scan.query([IMPORT_NS.0.as_slice()]).map_err(store)?;
    while let Some(row) = all.next().map_err(store)? {
        let (key, value): (Vec<u8>, Vec<u8>) =
            (row.get(0).map_err(store)?, row.get(1).map_err(store)?);
        let tag = cells::tag_of(&key).unwrap_or(0);
        let decoded = cells::decode(&value)
            .ok()
            .filter(|_| (1..=table::LAST).contains(&tag));
        let decoded = decoded.ok_or_else(|| verify_text(tag, "an IMPORT row is not an R0 row"))?;
        let int = |i: usize| match decoded.get(i) {
            Some(Cell::Int(v)) => *v,
            _ => 0,
        };
        let t = usize::from(tag);
        rows[t] += 1;
        fold[t] += if tag == table::USAGE {
            let headed = int(0) & cells::HEADLESS == 0;
            heads = [heads[0] + i128::from(int(3)), heads[1] + i128::from(int(4))];
            headless += i64::from(!headed);
            u64::from(headed) + u64::try_from(decoded.len().saturating_sub(5) / 7).unwrap_or(0)
        } else {
            1
        };
    }
    let mut source = [0i64; 8];
    for tag in 1..=table::LAST {
        let t = usize::from(tag);
        let count = format!("SELECT count(*) FROM {}", table_of(tag));
        source[t] = c.query_row(&count, [], |r| r.get(0)).map_err(store)?;
        if rows[t] != emitted[t] || i64::try_from(fold[t]) != Ok(source[t]) {
            let what = format!(
                "the 1.5.5 table holds {} rows; IMPORT holds {} rows folding to {}",
                source[t], rows[t], fold[t]
            );
            return Err(verify_text(tag, &what));
        }
    }
    let sums = "SELECT coalesce(sum(max(requests,0)),0),coalesce(sum(max(billable_requests,0)),0) FROM usage_windows WHERE model=''";
    let sums: (i64, i64) = c
        .query_row(sums, [], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(store)?;
    if heads != [i128::from(sums.0), i128::from(sums.1)] {
        return Err(verify_text(
            table::USAGE,
            "the summed heads differ from the 1.5.5 head rows",
        ));
    }
    Ok((source, headless))
}

/// The step boundaries of §5 a kill can fall on, all before COMMIT (the names `step` stops at).
#[cfg(test)]
pub(crate) const STEPS: [&str; 9] = [
    "detect", "probe", "lock", "gate", "convert", "verify", "poison", "record", "commit",
];
