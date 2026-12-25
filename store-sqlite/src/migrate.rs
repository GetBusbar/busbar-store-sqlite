// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §5 for SQLite (the settings bag rule is `settings::settle`). [`run_location`] is the data step
//! `open` runs first: one marker read on the current path; else the 1.5.5 structure check and the recoverable count on a read-only connection, the journal-mode probe
//! (live-writer check and lock in one), then one `BEGIN EXCLUSIVE` transaction: re-detect,
//! recount, native DDL, R0 rows into IMPORT, verify both ways, SUMMARY, the 1.5.5 tables kept as
//! `busbar155_*`, the stub, the marker, COMMIT. A kill before COMMIT leaves the legacy data intact.

use crate::cells::{self, table, Cell};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::store::IMPORT_NS;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use crate::schema::{
    quoted, CATALOGUE_BYTES, CATALOGUE_LIMIT, CATALOGUE_MAX_OBJECTS, FULL_FSYNC, PHYSICAL_VERSION,
    RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION, SLOT_ERA_VERSION,
};

/// One step of the SUMMARY digest chain: the chain value, then a row's key and value, to the next value.
pub(crate) type Chain<'a> = dyn FnMut(&[u8; 32], &[u8], &[u8]) -> Result<[u8; 32], String> + 'a;
/// Where `convert` hands each row: its tag, key and value.
type Sink<'a> = dyn FnMut(u8, &[u8], &[u8]) -> Result<(), String> + 'a;

/// What the data step needs from the host: the recoverable gate (`h.migrate_admit`, its refusal text carried
/// unchanged), a source of nonzero 16-byte identities (`h.random`) and the SHA-256 chain the SUMMARY digest is built
/// with (`h.digest`: the chain value, then a row's key and value). A plugin has no OS entropy and no hash of its own.
pub(crate) struct Env<'a> {
    pub(crate) gate: &'a mut dyn FnMut(u64) -> Result<(), String>,
    pub(crate) mint: &'a mut dyn FnMut() -> Result<[u8; 16], String>,
    pub(crate) chain: &'a mut Chain<'a>,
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

/// Where a test stops, slows or bends the data step; production runs [`Hooks::for_open`] with the host's log as
/// `warn`, which is told of each file mode the step changes. `busy` is
/// every connection's busy timeout, `tries` and `pause` how often a peer re-detects and probes
/// before LIVE_WRITER, `before_probe` runs between detect and the probe, `fail(step)` stops at a
/// boundary of [`STEPS`], `after_convert` runs once the R0 rows are written, and `skip(tag, i)`
/// leaves source row `i` out.
pub(crate) struct Hooks<'a> {
    pub(crate) busy: Duration,
    pub(crate) tries: u32,
    pub(crate) pause: Duration,
    pub(crate) warn: &'a dyn Fn(&str),
    pub(crate) before_probe: &'a dyn Fn(&Path),
    pub(crate) fail: &'a dyn Fn(&str) -> bool,
    pub(crate) after_convert: &'a dyn Fn(&Connection),
    pub(crate) skip: &'a dyn Fn(u8, u64) -> bool,
    #[cfg(test)]
    pub(crate) on_conn: &'a dyn Fn(&mut Connection),
    #[cfg(test)]
    pub(crate) on_recovery: &'a dyn Fn(),
}

impl Hooks<'static> {
    /// Zero disables both SQLite's busy handler and the §A5 peer retry loop.
    pub(crate) fn for_open(busy_timeout_ms: u64) -> Self {
        Self {
            busy: Duration::from_millis(busy_timeout_ms),
            tries: if busy_timeout_ms == 0 { 1 } else { 10 },
            pause: Duration::from_secs(1),
            warn: &|_: &str| {},
            before_probe: &|_: &Path| {},
            fail: &|_: &str| false,
            after_convert: &|_: &Connection| {},
            skip: &|_: u8, _: u64| false,
            #[cfg(test)]
            on_conn: &|_: &mut Connection| {},
            #[cfg(test)]
            on_recovery: &|| {},
        }
    }
}

/// The core-kind R0 tables read row for row: tag, table, primary key, the columns in R0 order.
const ROWS: [(u8, &str, &str, &str); 4] = [
    (table::CREDENTIAL, "credentials", "id", "id,key_id,kind,slot,public_id,secret,secret_form,created_at,updated_at,expires_at,revoked_at,revoke_reason,revision"),
    (table::REVISION, "store_revision", "id", "revision"),
    (table::DENY, "denylist", "sub", "sub,reason,created_at"),
    (table::AUDIT, "audit_log", "seq", "seq,ts,action,resource,outcome,principal,prev_hash,hash"),
];

/// The store's own bookkeeping table (its schema version): kept as `busbar155_*`, copied to nobody.
const BOOKKEEPING: &str = "store_meta";
const INSERT_RECORD: &str = "INSERT INTO records VALUES(?1,?2,?3)";
const LEGACY_VERSION: i64 = 6;
const MIGRATED_USER_VERSION: i64 = LEGACY_VERSION + 1;
/// Core's boot import scan uses a 4 MiB page budget (`PAGE_BYTES`); refuse larger rows before migrating.
const IMPORT_SCAN_MAX_BYTES: usize = 4 << 20;

/// One 1.5.5 table copied as legacy rows: its name, its columns in table order, its primary-key columns.
struct Legacy {
    name: String,
    /// The retired tag the table's records held in 1.5.5 (its `R0_HEAD` role).
    role: u8,
    columns: Vec<String>,
    primary: Vec<String>,
}

/// The role of each legacy table (DESIGN-REFINE R2): the retired R0 tag its records held in 1.5.5. The store states
/// which of its own tables held which records; what a column means stays core's.
const ROLES: [(&str, u8); 3] = [
    ("keys", busbar_plugin_sdk::store::R0_KEY),
    ("usage_windows", busbar_plugin_sdk::store::R0_USAGE),
    ("usage_metering", busbar_plugin_sdk::store::R0_METERING),
];

/// Every table of the 1.5.5 schema, by name (the released v1.0.6 schema the structure check holds the file to).
fn schema_tables(reference: &Connection) -> Result<Vec<String>, String> {
    let sql = "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name";
    reference
        .prepare(sql)
        .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
        .map_err(store)
}

/// The released v1.0.6 schema, in memory: the 1.5.5 on-disk format, which never changes again.
fn reference() -> Result<Connection, String> {
    let m = Connection::open_in_memory().map_err(store)?;
    m.execute_batch(include_str!("physical_format/released-1.0.6.sql"))
        .map_err(store)?;
    Ok(m)
}

struct LegacySchema {
    tables: Vec<String>,
    legacy: Vec<Legacy>,
}

/// The 1.5.5 tables copied as legacy rows: every table of the schema that no core-kind tag reads and that is not
/// the store's bookkeeping, with its columns and primary key from the schema itself (the store gives no column a
/// meaning). A table without a primary key has no stable row identity and is refused.
fn legacy_tables() -> Result<LegacySchema, String> {
    let m = reference()?;
    let tables = schema_tables(&m)?;
    let mut legacy = Vec::new();
    for name in &tables {
        if name == BOOKKEEPING || ROWS.iter().any(|r| r.1 == name) {
            continue;
        }
        let info: Vec<(String, i64)> = m
            .prepare("SELECT name,pk FROM pragma_table_info(?1) ORDER BY cid")
            .and_then(|mut st| {
                st.query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect()
            })
            .map_err(store)?;
        let mut keyed: Vec<&(String, i64)> = info.iter().filter(|c| c.1 > 0).collect();
        keyed.sort_by_key(|c| c.1);
        if keyed.is_empty() {
            return Err(format!(
                "UNKNOWN: the 1.5.5 table `{name}` has no primary key; nothing was written"
            ));
        }
        let Some(role) = ROLES.iter().find(|r| r.0 == name).map(|r| r.1) else {
            return Err(format!(
                "UNKNOWN: the 1.5.5 table `{name}` has no legacy role; nothing was written"
            ));
        };
        legacy.push(Legacy {
            primary: keyed.into_iter().map(|c| c.0.clone()).collect(),
            columns: info.into_iter().map(|c| c.0).collect(),
            role,
            name: name.clone(),
        });
    }
    Ok(LegacySchema { tables, legacy })
}

const LIVE: &str = "LIVE_WRITER: another process holds this SQLite file open (a running busbar \
    1.5.5 keeps it in WAL mode, idle or not; another busbar 1.6.0 converting it; or a client such as \
    the sqlite3 CLI): stop every 1.5.5 instance, let another 1.6.0's conversion finish and close \
    the file's other clients, then start 1.6.0 again; nothing was written";

/// The data step on the file at `path`. `env.gate` is asked for the count of recoverable credentials
/// before anything is written; its refusal is returned unchanged.
#[cfg(test)]
pub(crate) fn run(path: &str, env: &mut Env<'_>, hooks: &Hooks<'_>) -> Result<Arm, String> {
    let location = crate::schema::configured_path(Path::new(path)).map_err(|_| {
        "CONFIG: db_path names an unsupported or unavailable SQLite location".to_owned()
    })?;
    run_location(&location, env, hooks)
}

pub(crate) fn run_location(
    location: &crate::schema::Location,
    env: &mut Env<'_>,
    hooks: &Hooks<'_>,
) -> Result<Arm, String> {
    let file = &location.path;
    if file == Path::new(":memory:") {
        return Ok(Arm::Ephemeral);
    }
    let (mut admitted, mut attempt) = (0, 0);
    loop {
        attempt += 1;
        step(hooks, "detect")?;
        // Only a missing or empty file is fresh: a file whose metadata cannot be read is not evidence of one.
        match std::fs::metadata(file) {
            Ok(m) if m.len() > 0 => {}
            Ok(_) => {
                make_private(file, hooks)?;
                return Ok(Arm::Fresh);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Arm::Fresh),
            Err(e) => {
                return Err(format!(
                    "STORE: the SQLite file could not be inspected ({e}); nothing was written"
                ))
            }
        }
        // Detect and the count run inside one read transaction, closed before the probe.
        let found = inspect_file(file, hooks);
        let done = match found {
            Ok(Ok(arm)) => {
                make_private(file, hooks)?;
                return Ok(arm);
            }
            Ok(Err(n0)) => {
                if n0 > 0 && n0 != admitted {
                    (env.gate)(n0)?;
                    admitted = n0;
                }
                make_private(file, hooks)?;
                (hooks.before_probe)(file);
                step(hooks, "probe")?;
                probe(file, env, admitted, hooks)
            }
            Err(e) => Err(e),
        };
        match done {
            Err(e) if e == LIVE && attempt < hooks.tries => std::thread::sleep(hooks.pause),
            done => return done,
        }
    }
}

/// Makes this store's file, and the SQLite sidecars that hold its pages, private to their owner. Busbar 1.5.5 created
/// the file under the process umask (usually 0644), and a Kubernetes `fsGroup` widens it at each mount. It runs once
/// the file is known to be this store's or empty, so a foreign file keeps its mode. By path, never through a handle:
/// closing any descriptor of the file would drop the POSIX locks this process holds on it.
#[cfg(unix)]
fn make_private(file: &Path, hooks: &Hooks<'_>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut path = file.as_os_str().to_owned();
        path.push(suffix);
        let path = Path::new(&path);
        let private = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o077 != 0 => {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            }
            Ok(_) => continue,
            Err(e) => Err(e),
        };
        match private {
            Ok(()) => {
                match std::fs::symlink_metadata(path) {
                    Ok(after) if after.is_file() && after.permissions().mode() & 0o077 != 0 => {
                        return Err(format!(
                            "CONFIG: `{}` must not be group- or world-accessible, and its mode remained {:04o} after chmod 0600",
                            path.display(),
                            after.permissions().mode() & 0o7777
                        ));
                    }
                    Ok(_) => (hooks.warn)(&format!(
                        "Set the mode of `{}` to 0600: it was group- or world-accessible.",
                        path.display()
                    )),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "CONFIG: `{}` must not be group- or world-accessible, and its mode could not be verified ({e})",
                            path.display()
                        ));
                    }
                }
            }
            // A sidecar exists only while SQLite needs it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "CONFIG: `{}` must not be group- or world-accessible, and its mode could not be set to 0600 ({e})",
                    path.display()
                ))
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_private(_file: &Path, _hooks: &Hooks<'_>) -> Result<(), String> {
    Ok(())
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
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseCorrupt, DatabaseLocked, NotADatabase};
    match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => LIVE.to_owned(),
        Some(NotADatabase) => {
            format!("UNKNOWN: this file is not a valid SQLite database ({e}); nothing was written")
        }
        Some(DatabaseCorrupt) => {
            format!("CORRUPT: the SQLite database file is corrupt ({e}); nothing was written")
        }
        _ => format!("STORE: the SQLite store check failed ({e}); nothing was written"),
    }
}

/// Escapes control characters in untrusted schema identifiers before embedding them in logs/errors.
fn sanitize_log_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            for esc in c.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn immutable_uri(file: &Path) -> Option<String> {
    let text = file.to_str()?;
    let mut out = String::with_capacity(text.len() + 24);
    out.push_str("file:");
    if cfg!(windows) && !text.starts_with('/') && !text.starts_with('\\') {
        out.push_str("///");
    }
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            '\\' if cfg!(windows) => out.push('/'),
            _ => out.push(c),
        }
    }
    out.push_str("?immutable=1");
    Some(out)
}

/// A SQLite error on migration `COMMIT`: unlike pre-commit errors, a `COMMIT` error can leave the
/// on-disk outcome ambiguous (the transaction may have committed or rolled back), so it must never
/// claim "nothing was written" or map to `LIVE_WRITER`.
pub(crate) fn commit_error(e: rusqlite::Error) -> String {
    format!(
        "STORE: the SQLite 1.5.5 migration COMMIT failed ({e}); outcome is unknown — inspect the file before retrying"
    )
}

fn verify_text(tag: u8, what: &str) -> String {
    format!("VERIFY: R0 table {tag}: {what}; the 1.5.5 store was left as it was")
}

fn open(file: &Path, flags: OpenFlags, busy: Duration) -> Result<Connection, String> {
    let c = Connection::open_with_flags(file, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX);
    let c = c.map_err(store)?;
    c.busy_timeout(busy).map_err(store)?;
    c.execute_batch(FULL_FSYNC).map_err(store)?;
    Ok(c)
}

enum InspectError {
    ReadonlyRollback(rusqlite::Error),
    Message(String),
}

impl InspectError {
    fn into_string(self) -> String {
        match self {
            Self::ReadonlyRollback(e) => store(e),
            Self::Message(s) => s,
        }
    }
}

impl From<String> for InspectError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

fn inspect_sql(e: rusqlite::Error) -> InspectError {
    match e {
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK =>
        {
            InspectError::ReadonlyRollback(e)
        }
        other => InspectError::Message(store(other)),
    }
}

fn inspect_file(file: &Path, hooks: &Hooks<'_>) -> Result<Result<Arm, u64>, String> {
    let mut c = open(file, OpenFlags::SQLITE_OPEN_READ_ONLY, hooks.busy)?;
    match inspect_tx(&mut c) {
        Err(InspectError::ReadonlyRollback(orig)) => {
            drop(c);
            // Confirm ownership via an immutable read-only open before reopening read-write,
            // so a foreign database's hot rollback journal is never rolled back or deleted.
            let uri = immutable_uri(file).ok_or_else(|| store(orig))?;
            let imm = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(store)?;
            detect_raw(&imm).map_err(InspectError::into_string)?;
            drop(imm);
            #[cfg(test)]
            (hooks.on_recovery)();
            let mut rw = open(file, OpenFlags::SQLITE_OPEN_READ_WRITE, hooks.busy)?;
            inspect_tx(&mut rw).map_err(InspectError::into_string)
        }
        other => other.map_err(InspectError::into_string),
    }
}

fn inspect_tx(c: &mut Connection) -> Result<Result<Arm, u64>, InspectError> {
    let tx = c
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(inspect_sql)?;
    let found = match detect_raw(&tx)? {
        Some(arm) => Ok(arm),
        None => Err(recoverable_raw(&tx)?),
    };
    tx.finish().map_err(inspect_sql)?;
    Ok(found)
}

fn schema_names(c: &Connection) -> Result<Vec<(String, bool)>, InspectError> {
    let mut st = c
        .prepare(
            "SELECT name,type='table' FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT ?1",
        )
        .map_err(inspect_sql)?;
    let mut rows = st.query([CATALOGUE_LIMIT]).map_err(inspect_sql)?;
    let mut names = Vec::new();
    let mut used = 0usize;
    while let Some(row) = rows.next().map_err(inspect_sql)? {
        let name: String = row.get(0).map_err(inspect_sql)?;
        used = used.checked_add(name.len()).ok_or_else(|| {
            InspectError::Message(
                "UNKNOWN: this SQLite file's schema exceeds the catalogue bound; nothing was written"
                    .into(),
            )
        })?;
        if used > CATALOGUE_BYTES || names.len() == CATALOGUE_MAX_OBJECTS {
            return Err(InspectError::Message(
                "UNKNOWN: this SQLite file's schema exceeds the catalogue bound; nothing was written"
                    .into(),
            ));
        }
        names.push((name, row.get(1).map_err(inspect_sql)?));
    }
    Ok(names)
}

/// The marker verdict, then the 1.5.5 detect: `Some` for current and fresh, `None` for a 1.5.5
/// store to migrate; every other state refuses with its word, nothing written.
fn detect(c: &Connection) -> Result<Option<Arm>, String> {
    detect_raw(c).map_err(InspectError::into_string)
}

fn detect_raw(c: &Connection) -> Result<Option<Arm>, InspectError> {
    let marker = c.query_row(
        "SELECT value FROM meta WHERE key='physical_format'",
        [],
        |r| {
            let blob = r.get_ref(0)?.as_blob().unwrap_or_default();
            Ok(<[u8; 4]>::try_from(blob).ok().map(u32::from_le_bytes))
        },
    );
    let unsupported = match marker {
        Ok(Some(n)) if n == PHYSICAL_VERSION => {
            const FOREIGN: &str =
                "UNKNOWN: not a canonical SQLite dataset of this build; nothing was written";
            match crate::schema::current_schema(c) {
                Ok(true) => return Ok(Some(Arm::Current)),
                Ok(false) => return Err(InspectError::Message(FOREIGN.into())),
                Err(crate::schema::Error::Busy(_)) => {
                    return Err(InspectError::Message(LIVE.to_owned()))
                }
                Err(crate::schema::Error::Unavailable(text)) => {
                    return Err(InspectError::Message(format!(
                        "STORE: {text}; nothing was written"
                    )))
                }
                Err(_) => return Err(InspectError::Message(FOREIGN.into())),
            }
        }
        Ok(Some(n)) if n > PHYSICAL_VERSION => return Err(InspectError::Message(format!("NEWER: this store was written by a newer busbar (store format {n}, this build reads {PHYSICAL_VERSION}); start that busbar, or restore the backup taken before it"))),
        Ok(Some(n)) if n == RECEIPT_ERA_VERSION || n == SLOT_ERA_VERSION => Some((n, RECEIPT_ERA_REFUSAL)),
        Ok(Some(n)) => Some((n, "from a pre-release busbar 1.6 build")),
        Ok(None) => return Err(InspectError::Message("UNKNOWN: the native marker `meta.physical_format` is not a 4-byte store format; nothing was written".into())),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        // No `meta` table, or a foreign one without these columns: no marker (the 1.5.5 detect decides).
        // (rusqlite reports a statement the engine will not prepare as `SqlInputError`, else `SqliteFailure`.)
        Err(
            rusqlite::Error::SqliteFailure(_, Some(m))
            | rusqlite::Error::SqlInputError { msg: m, .. },
        ) if m.starts_with("no such table") || m.starts_with("no such column") => None,
        Err(e) => return Err(inspect_sql(e)),
    };
    if let Some((n, why)) = unsupported {
        return Err(InspectError::Message(format!(
            "UNSUPPORTED: store format {n}, {why}; restore the 1.5.5 backup and upgrade again"
        )));
    }
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(inspect_sql)?;
    let application_id: i64 = c
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(inspect_sql)?;
    let names = schema_names(c)?;
    // user_version is application-defined. Require the historical key and companion tables
    // before giving advice, especially when 1.5.5 would drop the pre-v5 tables on open.
    let has = |table: &str| {
        names
            .iter()
            .any(|(name, is_table)| *is_table && name == table)
    };
    let old_keys = has("virtual_keys")
        && (has("usage_counters") || has("usage_ledger") || has("aws_credentials"));
    let keys = has("keys") && has(BOOKKEEPING);
    match version {
        0 if names.is_empty() && application_id == 0 => Ok(Some(Arm::Fresh)),
        0 if names.is_empty() => Err(InspectError::Message(format!(
            "UNKNOWN: this SQLite file holds no busbar store this build knows (user_version {version}, application_id {application_id}, no native marker); nothing was written"
        ))),
        LEGACY_VERSION => {
            let reference = structure(&reference()?)?;
            let found = structure(c)?;
            let at = found.iter().zip(&reference).position(|(a, b)| a != b);
            let at = at.unwrap_or(found.len().min(reference.len()));
            match found.get(at).or_else(|| reference.get(at)) {
                None => Ok(None),
                Some((name, _)) => Err(InspectError::Message(format!(
                    "UNKNOWN: this sqlite store says schema v6, but its structure differs from busbar 1.5.5's at `{}`; nothing was written",
                    sanitize_log_text(name)
                ))),
            }
        }
        1..=4 if application_id == 0 && (old_keys || keys) => Err(InspectError::Message(format!(
            "UNSUPPORTED: this sqlite store is schema v{version}, from before busbar 1.5.0. \
             busbar 1.5.5 deletes these tables when it opens the file, and 1.6.0 cannot read \
             them, so 'upgrade to 1.5.5 first' would erase this data. Back up the file now and \
             export what you need with your own tools; then start 1.5.5 on it, or start 1.6.0 \
             on a new store"
        ))),
        5 if application_id == 0 && keys && has("store_revision") && has("credentials") => Err(InspectError::Message(format!("UNSUPPORTED: sqlite schema v{version} is busbar 1.5.0-1.5.4: start 1.5.5 once on this file, stop it, then start 1.6.0"))),
        _ => Err(InspectError::Message(format!("UNKNOWN: this SQLite file holds no busbar store this build knows (user_version {version}, no native marker); nothing was written"))),
    }
}

/// The 1.5.5 structure fingerprint (§A5 sqlite): per object, by type and name, its kind, table and
/// canonical SQL, then the rows of its catalog pragmas.
fn structure(c: &Connection) -> Result<Vec<(String, String)>, InspectError> {
    let mut st = c
        .prepare("SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema WHERE name NOT GLOB 'sqlite_stat[0-9]*' ORDER BY type,name LIMIT ?1")
        .map_err(inspect_sql)?;
    let mut rows = st.query([CATALOGUE_LIMIT]).map_err(inspect_sql)?;
    let mut objects = Vec::new();
    let mut used = 0usize;
    while let Some(row) = rows.next().map_err(inspect_sql)? {
        let kind: String = row.get(0).map_err(inspect_sql)?;
        let name: String = row.get(1).map_err(inspect_sql)?;
        let table: String = row.get(2).map_err(inspect_sql)?;
        let sql: String = row.get(3).map_err(inspect_sql)?;
        used = used
            .checked_add(kind.len() + name.len() + table.len() + sql.len())
            .ok_or_else(|| {
                InspectError::Message(
                    "UNKNOWN: this SQLite file's schema exceeds the catalogue bound; nothing was written".into(),
                )
            })?;
        if used > CATALOGUE_BYTES || objects.len() == CATALOGUE_MAX_OBJECTS {
            return Err(InspectError::Message(
                "UNKNOWN: this SQLite file's schema exceeds the catalogue bound; nothing was written".into(),
            ));
        }
        objects.push((kind, name, table, sql));
    }
    let mut out = Vec::with_capacity(objects.len());
    for (kind, name, table, sql) in objects {
        let mut text = format!("{kind} {table} {}", canonical(&sql));
        let pragmas: &[&str] = match kind.as_str() {
            "table" => &["table_xinfo", "foreign_key_list", "index_list"],
            "index" => &["index_xinfo"],
            _ => &[],
        };
        for pragma in pragmas {
            let mut st = c
                .prepare(&format!("SELECT * FROM pragma_{pragma}(?1)"))
                .map_err(inspect_sql)?;
            let n = st.column_count();
            let mut rows = st.query([&name]).map_err(inspect_sql)?;
            while let Some(row) = rows.next().map_err(inspect_sql)? {
                text.push('\n');
                for i in 0..n {
                    let _ = write!(text, "{:?}|", row.get_ref(i).map_err(inspect_sql)?);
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
        } else if let Some(comment) = rest.strip_prefix("/*") {
            (None, comment.find("*/").map_or(rest.len(), |end| end + 4))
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
fn recoverable_raw(c: &Connection) -> Result<u64, InspectError> {
    let sql = "SELECT count(*) FROM credentials WHERE secret_form = 'recoverable'";
    c.query_row(sql, [], |r| r.get(0))
        .map(i64::unsigned_abs)
        .map_err(inspect_sql)
}

fn recoverable(c: &Connection) -> Result<u64, String> {
    recoverable_raw(c).map_err(InspectError::into_string)
}

/// The journal-mode probe, the live-writer check and lock in one: a running 1.5.5 holds the file
/// in WAL for life, so leaving WAL fails while it runs, idle or not.
fn probe(file: &Path, env: &mut Env<'_>, admitted: u64, hooks: &Hooks<'_>) -> Result<Arm, String> {
    let mut c = open(file, OpenFlags::SQLITE_OPEN_READ_WRITE, hooks.busy)?;
    let pragma = |c: &Connection, sql: &str| {
        c.query_row(sql, [], |r| r.get::<_, String>(0))
            .map_err(store)
    };
    pragma(&c, "PRAGMA locking_mode = EXCLUSIVE")?;
    let was_wal = pragma(&c, "PRAGMA journal_mode")?.eq_ignore_ascii_case("wal");
    if !pragma(&c, "PRAGMA journal_mode = DELETE")?.eq_ignore_ascii_case("delete") {
        return Err(LIVE.to_owned());
    }
    let result = transact(&mut c, env, admitted, hooks);
    // WAL is persistent and the probe runs outside the transaction. Restore it under the
    // same exclusive lock after rollback, including a re-detection that found a peer's store.
    if was_wal && result != Ok(Arm::Migrated) {
        let restored = c.query_row("PRAGMA journal_mode = WAL", [], |r| r.get::<_, String>(0));
        if !matches!(&restored, Ok(mode) if mode.eq_ignore_ascii_case("wal")) {
            let failed = format!(
                "failed to restore SQLite WAL mode ({restored:?}); file state is unknown — inspect the file before retrying"
            );
            // The leading word of what stopped the step decides the answer class, so it stays in front.
            return Err(match result {
                Err(cause) => format!("{cause}; then {failed}"),
                Ok(_) => format!("STORE: {failed}"),
            });
        }
    }
    result
}

/// The one transaction. Every exit before COMMIT rolls back before the probe releases its lock.
fn transact(
    c: &mut Connection,
    env: &mut Env<'_>,
    admitted: u64,
    hooks: &Hooks<'_>,
) -> Result<Arm, String> {
    step(hooks, "lock")?;
    #[cfg(test)]
    (hooks.on_conn)(c);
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
        (env.gate)(n1)?;
    }
    step(hooks, "convert")?;
    let schema_ref = legacy_tables()?;
    let legacy = &schema_ref.legacy;
    conn.execute_batch(crate::schema::DDL).map_err(store)?;
    let (emitted, digest) = write(conn, legacy, hooks.skip, &mut *env.chain)?;
    (hooks.after_convert)(conn);
    step(hooks, "verify")?;
    let source = verify(conn, legacy, &emitted)?;
    // SUMMARY: the versions, then per tag 1..=LAST `source_rows`, `emitted`, `consumed` (0); the headless cells
    // (none: the store groups nothing), `ignored` (0) and the digest.
    let mut summary = vec![
        Cell::Int(LEGACY_VERSION),
        Cell::Int(i64::from(PHYSICAL_VERSION)),
    ];
    for (rows, written) in source.into_iter().zip(emitted).skip(1) {
        let written = i64::try_from(written).unwrap_or(i64::MAX);
        summary.extend([Cell::Int(rows), Cell::Int(written), Cell::Int(0)]);
    }
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    let (key, value) = (cells::key(table::SUMMARY, &[]), cells::value(&summary));
    conn.execute(INSERT_RECORD, params![IMPORT_NS.as_slice(), key, value])
        .map_err(store)?;
    step(hooks, "poison")?;
    for name in &schema_ref.tables {
        let rename = format!(
            "ALTER TABLE {} RENAME TO {}",
            quoted(name),
            quoted(&format!("busbar155_{name}"))
        );
        conn.execute_batch(&rename).map_err(store)?;
    }
    // The stub is this store's empty-origin barrier, as a fresh store has it: 1.5.5's
    // `store_revision` with triggers that abort every write, so 1.5.5's open fails at its seed.
    crate::schema::install_empty_origin(conn).map_err(|e| match e {
        crate::schema::Error::Busy(_) => LIVE.to_owned(),
        crate::schema::Error::Changed => {
            "UNKNOWN: the SQLite store schema changed during migration; nothing was written"
                .to_owned()
        }
        other => format!("STORE: the 1.5.5 stub was not written ({other:?}); nothing was written"),
    })?;
    step(hooks, "record")?;
    let mut ids = [[0; 16]; 3];
    for id in &mut ids {
        *id = (env.mint)()?;
    }
    crate::schema::insert_meta(conn, &ids).map_err(store)?;
    conn.execute_batch(&format!("PRAGMA user_version = {MIGRATED_USER_VERSION}"))
        .map_err(store)?;
    step(hooks, "commit")?;
    tx.commit().map_err(commit_error)?;
    Ok(Arm::Migrated)
}

/// One stored value as a cell, borrowed from the row; a TEXT that is not UTF-8 is refused naming the table.
fn cell<'a>(value: ValueRef<'a>, name: &str) -> Result<Cell<'a>, String> {
    Ok(match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(v) => Cell::Int(v),
        ValueRef::Real(v) => Cell::Real(v.to_bits()),
        ValueRef::Text(t) => Cell::Text(std::str::from_utf8(t).map_err(|_| {
            format!("UNKNOWN: a TEXT value in the 1.5.5 table `{name}` is not UTF-8; nothing was written")
        })?),
        ValueRef::Blob(b) => Cell::Blob(b),
    })
}

/// Bounded pre-check before encoding a cell into `SecureVec` so an oversized legacy TEXT/BLOB
/// cannot exhaust memory before `write`'s exact `scan_row_fits` refusal.
fn check_cell_budget(tag: u8, current: usize, cell: &Cell<'_>) -> Result<(), String> {
    let raw = match *cell {
        Cell::Text(s) => s.len(),
        Cell::Blob(b) => b.len(),
        _ => 0,
    };
    if raw > IMPORT_SCAN_MAX_BYTES || current.saturating_add(raw) > IMPORT_SCAN_MAX_BYTES {
        return Err(format!(
            "UNKNOWN: R0 table {tag} row exceeds the scan reply limit; nothing was written"
        ));
    }
    Ok(())
}

/// Every R0 row the 1.5.5 store holds, in tag order, as `sink(tag, key, value)`: the core-kind tables row for
/// row, then every legacy table's rows as legacy rows, cell for cell. A row for which `skip(tag, index)` answers
/// `true` is left out (`index` counts the rows of one tag).
fn convert(
    c: &Connection,
    legacy: &[Legacy],
    skip: &dyn Fn(u8, u64) -> bool,
    sink: &mut Sink<'_>,
) -> Result<(), String> {
    let (mut key, mut value) = (SecureVec::new(), SecureVec::new());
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
            key.clear();
            key.extend_from_slice(&[tag]);
            value.clear();
            for (columns, out) in [(0..width, &mut key), (width..n, &mut value)] {
                for i in columns {
                    let c = cell(row.get_ref(i).map_err(store)?, name)?;
                    check_cell_budget(tag, out.len(), &c)?;
                    cells::encode_secure(&[c], out);
                }
            }
            sink(tag, &key, &value)?;
        }
    }
    let mut index = 0;
    for table in legacy {
        let columns: Vec<String> = table
            .columns
            .iter()
            .map(String::as_str)
            .map(quoted)
            .collect();
        let primary: Vec<String> = table
            .primary
            .iter()
            .map(String::as_str)
            .map(quoted)
            .collect();
        let at: Vec<usize> = table
            .primary
            .iter()
            .filter_map(|p| table.columns.iter().position(|c| c == p))
            .collect();
        let select = format!(
            "SELECT {} FROM {} ORDER BY {}",
            columns.join(","),
            quoted(&table.name),
            primary.join(",")
        );
        let mut st = c.prepare(&select).map_err(store)?;
        let mut rows = st.query([]).map_err(store)?;
        let table_id = cells::value(&[Cell::Text(&table.name)]);
        let mut offsets = Vec::with_capacity(columns.len() + 1);
        let mut headed = false;
        while let Some(row) = rows.next().map_err(store)? {
            index += 1;
            if !headed {
                headed = true;
                // The head first, before the table's first row: the table id, its role, its key-cell count, then
                // the name of every cell that follows the table id in its rows (the 1.5.5 reference names: this
                // store's columns are the reference's). A table with no row has no head: nothing reads one.
                key.clear();
                key.extend_from_slice(&[table::HEAD]);
                key.extend_from_slice(&table_id);
                value.clear();
                value.extend_from_slice(&table_id);
                cells::encode_secure(
                    &[
                        Cell::Int(i64::from(table.role)),
                        Cell::Int(i64::try_from(at.len()).unwrap_or(i64::MAX)),
                    ],
                    &mut value,
                );
                for column in &table.columns {
                    cells::encode_secure(&[Cell::Text(column)], &mut value);
                }
                sink(table::HEAD, &key, &value)?;
            }
            if skip(table::ROW, index - 1) {
                continue;
            }
            value.clear();
            value.extend_from_slice(&table_id);
            offsets.clear();
            for i in 0..columns.len() {
                offsets.push(value.len());
                let c = cell(row.get_ref(i).map_err(store)?, &table.name)?;
                check_cell_budget(table::ROW, value.len(), &c)?;
                cells::encode_secure(&[c], &mut value);
            }
            offsets.push(value.len());
            // The key carries the same encoded cells, in primary-key order.
            key.clear();
            key.extend_from_slice(&[table::ROW]);
            key.extend_from_slice(&table_id);
            for &i in &at {
                key.extend_from_slice(&value[offsets[i]..offsets[i + 1]]);
            }
            sink(table::ROW, &key, &value)?;
        }
    }
    Ok(())
}

/// Every R0 row into IMPORT, insert-only (the namespace was created empty in this transaction):
/// the rows written per tag, and the SUMMARY digest over them (a SHA-256 chain: each row folds its key and value
/// into the previous value, starting from 32 zero bytes).
fn write(
    c: &Connection,
    legacy: &[Legacy],
    skip: &dyn Fn(u8, u64) -> bool,
    chain: &mut Chain<'_>,
) -> Result<([u64; TAGS], [u8; 32]), String> {
    let (mut emitted, mut digest) = ([0u64; TAGS], [0u8; 32]);
    let mut insert = c.prepare(INSERT_RECORD).map_err(store)?;
    convert(c, legacy, skip, &mut |tag, key, value| {
        if key.len().saturating_add(value.len()) > IMPORT_SCAN_MAX_BYTES
            || !crate::engine::scan_row_fits(key.len(), value.len())
        {
            return Err(format!(
                "UNKNOWN: R0 table {tag} row exceeds the scan reply limit; nothing was written"
            ));
        }
        insert
            .execute(params![IMPORT_NS.as_slice(), key, value])
            .map_err(store)?;
        digest = chain(&digest, key, value)?;
        // A head is no record of its own: SUMMARY counts tags 1..=LAST, never heads.
        if let Some(n) = emitted.get_mut(usize::from(tag)) {
            *n += 1;
        }
        Ok(())
    })?;
    Ok((emitted, digest))
}

/// The tags SUMMARY counts, 0 (SUMMARY itself) through [`table::LAST`].
const TAGS: usize = table::LAST as usize + 1;

/// Borrow one projected BLOB while retaining rusqlite's typed-column error on corrupt input.
fn blob<'a>(row: &'a rusqlite::Row<'_>, index: usize, name: &str) -> rusqlite::Result<&'a [u8]> {
    let value = row.get_ref(index)?;
    value
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidColumnType(index, name.into(), value.data_type()))
}

/// Compare BLOBs byte for byte in SQLite. A missing record has a NULL value in the
/// left join. Unused parameter pairs in the final or byte-limited batch are NULL too.
fn verify_source(c: &Connection, legacy: &[Legacy]) -> Result<(), String> {
    const BATCH: usize = 64;
    const BYTES: usize = 1 << 20;
    let pairs = "(?,?),".repeat(BATCH - 1);
    let sql = format!(
        "WITH expected(k,v) AS (VALUES {pairs}(?,?))
         SELECT expected.k FROM expected LEFT JOIN records AS r
         ON r.namespace=? AND r.key=expected.k
         WHERE expected.k IS NOT NULL AND r.value IS NOT expected.v LIMIT 1"
    );
    let mut lookup = c.prepare(&sql).map_err(store)?;
    let check = |st: &mut rusqlite::Statement<'_>| {
        st.raw_bind_parameter(2 * BATCH + 1, IMPORT_NS.as_slice())
            .map_err(store)?;
        let mut rows = st.raw_query();
        if let Some(row) = rows.next().map_err(store)? {
            let tag = cells::tag_of(blob(row, 0, "key").map_err(store)?).unwrap_or(0);
            return Err(verify_text(tag, "a 1.5.5 row is missing or differs"));
        }
        Ok(())
    };
    let (mut count, mut bytes) = (0, 0);
    convert(c, legacy, &|_, _| false, &mut |_, key, value| {
        // A single large row may exceed BYTES, but never stage a batch of such rows.
        let size = key.len() + value.len();
        if count == BATCH || (count > 0 && bytes + size > BYTES) {
            check(&mut lookup)?;
            lookup.clear_bindings();
            count = 0;
            bytes = 0;
        }
        lookup
            .raw_bind_parameter(2 * count + 1, key)
            .map_err(store)?;
        lookup
            .raw_bind_parameter(2 * count + 2, value)
            .map_err(store)?;
        count += 1;
        bytes += size;
        Ok(())
    })?;
    if count > 0 {
        check(&mut lookup)?;
    }
    Ok(())
}

/// Verify both ways (§A5): every R0 row the source holds is in IMPORT byte for byte; IMPORT holds exactly as many
/// rows as were written, per tag, and as many legacy rows of each table as that table holds. Answers `source_rows`
/// per tag (the legacy tag: the rows of every legacy table).
fn verify(c: &Connection, legacy: &[Legacy], emitted: &[u64; TAGS]) -> Result<[i64; TAGS], String> {
    verify_source(c, legacy)?;
    let (mut rows, mut heads) = ([0u64; TAGS], 0usize);
    let mut per_table = vec![0u64; legacy.len()];
    let scan = "SELECT key,value FROM records WHERE namespace=?1";
    let mut scan = c.prepare(scan).map_err(store)?;
    let mut all = scan.query([IMPORT_NS.as_slice()]).map_err(store)?;
    while let Some(row) = all.next().map_err(store)? {
        let key = blob(row, 0, "key").map_err(store)?;
        let value = blob(row, 1, "value").map_err(store)?;
        let tag = cells::tag_of(key).unwrap_or(0);
        if tag == table::HEAD {
            // Each head was read back byte for byte above; here only their number.
            heads += 1;
            continue;
        }
        let written = ROWS.iter().any(|r| r.0 == tag) || tag == table::ROW;
        let invalid_row = || verify_text(tag, "an IMPORT row is not an R0 row");
        if !written {
            return Err(invalid_row());
        }
        // Validate the entire value. Only its first cell is needed to count a legacy table.
        let mut first = None;
        cells::visit(value, |cell| {
            if first.is_none() {
                first = Some(cell);
            }
        })
        .map_err(|_| invalid_row())?;
        rows[usize::from(tag)] += 1;
        if tag == table::ROW {
            let at = match first {
                Some(Cell::Text(name)) => legacy.iter().position(|t| t.name == name),
                _ => None,
            };
            let at = at.ok_or_else(|| verify_text(tag, "a legacy row names no 1.5.5 table"))?;
            per_table[at] += 1;
        }
    }
    let count = |name: &str| -> Result<i64, String> {
        let sql = format!("SELECT count(*) FROM {}", quoted(name));
        c.query_row(&sql, [], |r| r.get(0)).map_err(store)
    };
    let headed = per_table.iter().filter(|held| **held > 0).count();
    if heads != headed {
        let what =
            format!("IMPORT holds {heads} legacy heads for {headed} legacy tables with rows");
        return Err(verify_text(table::HEAD, &what));
    }
    let mut source = [0i64; TAGS];
    for (tag, name, _, _) in ROWS {
        source[usize::from(tag)] = count(name)?;
    }
    for (table, held) in legacy.iter().zip(&per_table) {
        let n = count(&table.name)?;
        if i64::try_from(*held) != Ok(n) {
            let what = format!(
                "the 1.5.5 table `{}` holds {n} rows; IMPORT holds {held} of its legacy rows",
                table.name
            );
            return Err(verify_text(table::ROW, &what));
        }
        source[usize::from(table::ROW)] += n;
    }
    for tag in 1..=table::LAST {
        let t = usize::from(tag);
        if rows[t] != emitted[t] || i64::try_from(rows[t]) != Ok(source[t]) {
            let what = format!(
                "the 1.5.5 tables hold {} rows; IMPORT holds {} rows of {} written",
                source[t], rows[t], emitted[t]
            );
            return Err(verify_text(tag, &what));
        }
    }
    Ok(source)
}

/// The step boundaries of §5 a kill can fall on, all before COMMIT (the names `step` stops at).
#[cfg(test)]
pub(crate) const STEPS: [&str; 9] = [
    "detect", "probe", "lock", "gate", "convert", "verify", "poison", "record", "commit",
];
