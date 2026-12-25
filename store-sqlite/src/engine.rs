// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SQLite store engine: runs read, scan, commit, and clock over a single mutex-guarded connection.
//! Reads/scans use `BEGIN DEFERRED`, commits use `BEGIN IMMEDIATE`; `slots` is isolated from `records`.
//! Capacity refusals are returned only after explicit rollback; `COMMIT` errors are ambiguous and always `FAILED`.

use std::sync::{Mutex, MutexGuard};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::plumbing::{
    self as slot, CommitSlot, Cond, Judgement, Mut, SlotRow, Verdict,
};
use busbar_plugin_sdk::typed::store::{self as wire, room, Bad, Read, Rows, Scan, Values};
use rusqlite::{params, Connection};

use crate::schema::{self, PHYSICAL_VERSION};
use crate::settings::Settings;

pub(crate) const OUT_MAX: usize = 16 << 20;

pub(crate) fn scan_row_fits(key_len: usize, value_len: usize) -> bool {
    if key_len > OUT_MAX || value_len > OUT_MAX {
        return false;
    }
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let row = room(std::mem::size_of::<wire::RowRec>() + key_len + value_len);
    let next = room(key_len);
    done + row + next <= OUT_MAX
}

pub(crate) type Mint<'a> = &'a mut dyn FnMut() -> Result<[u8; 16], String>;

const GET: &str = "SELECT value FROM records WHERE namespace=?1 AND key=?2";
const PUT: &str = "INSERT INTO records VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value";
const DELETE: &str = "DELETE FROM records WHERE namespace=?1 AND key=?2";
// Nonempty prefixes keep the exact `substr`/`length` filter and add the implied BLOB
// bounds `[prefix, successor)`, so SQLite seeks the run instead of visiting the namespace.
// Empty prefixes use a length-only statement because substr(empty_blob,1,0) is NULL.
const DELETE_LENGTH: &str = "DELETE FROM records WHERE namespace=?1 AND length(key)=?2";
const DELETE_RANGE_FROM: &str =
    "DELETE FROM records WHERE namespace=?1 AND substr(key,1,?2)=?3 AND length(key)=?4 AND key>=?3";
const DELETE_RANGE_WITHIN: &str = "DELETE FROM records WHERE namespace=?1 AND substr(key,1,?2)=?3 AND length(key)=?4 AND key>=?3 AND key<?5";
// Unary `+` on `namespace=+?1` keeps the bound value out of SQLite query planning so cached scan statements
// are not recompiled when bindings are cleared; `key>=?2` seeks the BLOB prefix run and excludes non-BLOB keys.
pub(crate) const SCAN_FROM: &str =
    "SELECT key,value FROM records WHERE namespace=+?1 AND key>=?2 ORDER BY key";
pub(crate) const SCAN_AFTER: &str =
    "SELECT key,value FROM records WHERE namespace=+?1 AND key>?2 ORDER BY key";
const OBSERVE: &str = "SELECT unixepoch() FROM meta WHERE key='dataset'";
const SLOT_ROW: &str = "SELECT seq,fp,verdict,observed FROM slots WHERE writer=?1 AND slot=?2";
const SLOT_RECORD: &str = "INSERT INTO slots VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(writer,slot) DO UPDATE SET seq=excluded.seq, fp=excluded.fp, verdict=excluded.verdict, observed=excluded.observed";
const SLOTS_CLOSE: &str = "DELETE FROM slots WHERE writer=?1";
// `Tx` runs cached BEGIN/COMMIT/ROLLBACK statements instead of rusqlite's `Transaction`, which reparses each time.
const DEFERRED: &str = "BEGIN DEFERRED";
const IMMEDIATE: &str = "BEGIN IMMEDIATE";

// Exceeds rusqlite's default cache size (16) so all static statements stay cached without eviction.
const STATEMENTS: usize = 32;

const BOUND: usize = 64;

// What a scan page keeps between scans; a larger page is given back, or one 16 MiB page would stay for good.
const PAGE_KEPT: usize = 1 << 20;

pub(crate) struct Conn {
    sqlite: Connection,
    scratch: Scratch,
}

impl std::ops::Deref for Conn {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.sqlite
    }
}

impl std::ops::DerefMut for Conn {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.sqlite
    }
}

#[derive(Default)]
struct Scratch {
    // Staged scan ROW tails (key || value); wiped on entry exit via `Reused`.
    page: SecureVec,
    rows: Vec<(u32, usize, usize)>,
    advances: Vec<u64>,
    bound: Vec<u8>,
}

struct Reused<'s>(&'s mut Scratch);

impl Drop for Reused<'_> {
    fn drop(&mut self) {
        let s = &mut *self.0;
        s.page.clear();
        s.page.shrink_when_empty(PAGE_KEPT);
        s.rows.clear();
        if s.rows.capacity() > 4096 {
            s.rows.shrink_to(4096);
        }
        s.advances.clear();
        if s.advances.capacity() > 4096 {
            s.advances.shrink_to(4096);
        }
        s.bound.clear();
        if s.bound.capacity() > 65_536 {
            s.bound.shrink_to(65_536);
        }
    }
}

// Lazily borrows each cached statement once per commit to avoid repeated rusqlite cache lookups.
struct Statements<'c> {
    c: &'c Connection,
    get: Option<rusqlite::CachedStatement<'c>>,
    put: Option<rusqlite::CachedStatement<'c>>,
    delete: Option<rusqlite::CachedStatement<'c>>,
    delete_length: Option<rusqlite::CachedStatement<'c>>,
    delete_from: Option<rusqlite::CachedStatement<'c>>,
    delete_within: Option<rusqlite::CachedStatement<'c>>,
    slots_close: Option<rusqlite::CachedStatement<'c>>,
}

impl<'c> Statements<'c> {
    fn new(c: &'c Connection) -> Self {
        Self {
            c,
            get: None,
            put: None,
            delete: None,
            delete_length: None,
            delete_from: None,
            delete_within: None,
            slots_close: None,
        }
    }
    fn get(&mut self) -> Result<&mut rusqlite::CachedStatement<'c>, Fail> {
        cached(self.c, &mut self.get, GET)
    }
    fn put(&mut self) -> Result<&mut rusqlite::CachedStatement<'c>, Fail> {
        cached(self.c, &mut self.put, PUT)
    }
    fn delete(&mut self) -> Result<&mut rusqlite::CachedStatement<'c>, Fail> {
        cached(self.c, &mut self.delete, DELETE)
    }
}

fn cached<'s, 'c>(
    c: &'c Connection,
    held: &'s mut Option<rusqlite::CachedStatement<'c>>,
    sql: &str,
) -> Result<&'s mut rusqlite::CachedStatement<'c>, Fail> {
    if held.is_none() {
        *held = Some(c.prepare_cached(sql).map_err(db)?);
    }
    held.as_mut().ok_or_else(corrupt)
}

struct Tx<'c>(&'c Connection);

fn run(c: &Connection, statement: &str) -> rusqlite::Result<()> {
    c.prepare_cached(statement)?.execute([]).map(drop)
}

impl<'c> Tx<'c> {
    fn begin(c: &'c mut Connection, begin: &str) -> rusqlite::Result<Self> {
        // Drop's ROLLBACK is best effort. If it failed, the connection is still inside the earlier transaction:
        // end it now, or every later entry fails to BEGIN until the process restarts.
        if !c.is_autocommit() {
            run(c, "ROLLBACK")?;
        }
        run(c, begin)?;
        Ok(Self(c))
    }
    fn commit(self) -> rusqlite::Result<()> {
        run(self.0, "COMMIT")
    }
    fn rollback(self) -> Result<(), Fail> {
        run(self.0, "ROLLBACK").map_err(db)?;
        if !self.0.is_autocommit() {
            return Err(Fail::failed(failed::F_UNAVAILABLE));
        }
        Ok(())
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if !self.0.is_autocommit() {
            let _ = run(self.0, "ROLLBACK");
        }
    }
}

impl std::ops::Deref for Tx<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.0
    }
}

fn db(e: rusqlite::Error) -> Fail {
    crate::cold::db(e)
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

fn corrupt() -> Fail {
    Fail::failed_because(failed::F_INTERNAL, "sqlite store state is inconsistent")
}

fn unread(e: schema::Error) -> Fail {
    match e {
        schema::Error::Busy(text) => Fail::failed_because(failed::F_BUSY, text),
        schema::Error::Unavailable(text) => Fail::failed_because(failed::F_UNAVAILABLE, text),
        schema::Error::Corrupt => corrupt(),
        schema::Error::Bounds => limit(),
        schema::Error::Unsupported | schema::Error::HardLinked | schema::Error::Changed => {
            Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the SQLite catalogue or meta rows could not be read or written",
            )
        }
    }
}

fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(Bad::Malformed.fail());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

#[cfg(test)]
pub(crate) fn delete_range(
    c: &Connection,
    ns: [u8; 16],
    prefix: &[u8],
    length: i64,
    extended: &mut Vec<u8>,
) -> Result<usize, CandidateError> {
    apply_range(&mut Statements::new(c), ns, prefix, length, extended)
}

fn apply_range(
    st: &mut Statements<'_>,
    ns: [u8; 16],
    prefix: &[u8],
    length: i64,
    extended: &mut Vec<u8>,
) -> Result<usize, CandidateError> {
    if prefix.is_empty() {
        let statement = cached(st.c, &mut st.delete_length, DELETE_LENGTH)?;
        bind_all(statement, &[&ns.as_slice(), &length])?;
        return statement
            .raw_execute()
            .map_err(|e| CandidateError::Other(db(e)));
    }
    let mut upper = [0; BOUND];
    // Increment the last non-FF byte and discard everything after it.
    let bound = if let Some(end) = prefix.iter().rposition(|b| *b != 0xff) {
        let bytes = if let Some(bytes) = upper.get_mut(..=end) {
            bytes.copy_from_slice(&prefix[..=end]);
            bytes
        } else {
            extended.clear();
            extended
                .try_reserve(end + 1)
                .map_err(|_| CandidateError::Other(limit()))?;
            extended.extend_from_slice(&prefix[..=end]);
            extended.as_mut_slice()
        };
        bytes[end] += 1;
        Some(&*bytes)
    } else {
        None
    };
    let n = i64::try_from(prefix.len()).unwrap_or(i64::MAX);
    let statement = match bound {
        Some(upper) => {
            let statement = cached(st.c, &mut st.delete_within, DELETE_RANGE_WITHIN)?;
            bind_all(statement, &[&ns.as_slice(), &n, &prefix, &length, &upper])?;
            statement
        }
        None => {
            let statement = cached(st.c, &mut st.delete_from, DELETE_RANGE_FROM)?;
            bind_all(statement, &[&ns.as_slice(), &n, &prefix, &length])?;
            statement
        }
    };
    statement
        .raw_execute()
        .map_err(|e| CandidateError::Other(db(e)))
}

fn with_value<T>(
    statement: &mut rusqlite::Statement<'_>,
    ns: [u8; 16],
    key: &[u8],
    f: impl FnOnce(Option<&[u8]>) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let mut rows = statement.query(params![ns.as_slice(), key]).map_err(db)?;
    let Some(row) = rows.next().map_err(db)? else {
        return f(None);
    };
    let value = row
        .get_ref(0)
        .map_err(|_| corrupt())?
        .as_blob()
        .map_err(|_| corrupt())?;
    f(Some(value))
}

fn generation(get: &mut rusqlite::Statement<'_>, ns: [u8; 16]) -> Result<u64, Fail> {
    with_value(get, wire::GENERATION_NS, &ns, |v| {
        let Some(v) = v else {
            return Ok(0);
        };
        match u64::from_le_bytes(v.try_into().map_err(|_| corrupt())?) {
            0 => Err(corrupt()),
            n => Ok(n),
        }
    })
}

fn put(statements: &mut Statements<'_>, ns: [u8; 16], key: &[u8], v: &[u8]) -> Result<(), Fail> {
    statements
        .put()?
        .execute(params![ns.as_slice(), key, v])
        .map(drop)
        .map_err(db)
}

fn slot_row(c: &Connection, writer: [u8; 16], index: u32) -> Result<Option<SlotRow>, Fail> {
    let mut statement = c.prepare_cached(SLOT_ROW).map_err(db)?;
    let mut rows = statement
        .query(params![writer.as_slice(), i64::from(index)])
        .map_err(db)?;
    let Some(row) = rows.next().map_err(db)? else {
        return Ok(None);
    };
    let seq: i64 = row.get(0).map_err(|_| corrupt())?;
    let fp: [u8; 32] = row
        .get_ref(1)
        .map_err(|_| corrupt())?
        .as_blob()
        .map_err(|_| corrupt())?
        .try_into()
        .map_err(|_| corrupt())?;
    let verdict: i64 = row.get(2).map_err(|_| corrupt())?;
    let verdict =
        Verdict::from_u8(u8::try_from(verdict).map_err(|_| corrupt())?).map_err(|_| corrupt())?;
    let observed: i64 = row.get(3).map_err(|_| corrupt())?;
    // u64 values are stored bit-for-bit in SQLite's signed INTEGER.
    Ok(Some(SlotRow {
        seq: seq as u64,
        fp,
        verdict,
        observed: observed as u64,
    }))
}

fn record(
    c: &Connection,
    writer: [u8; 16],
    index: u32,
    seq: u64,
    fp: &[u8; 32],
    verdict: Verdict,
    observed: u64,
) -> Result<(), Fail> {
    c.prepare_cached(SLOT_RECORD)
        .and_then(|mut s| {
            s.execute(params![
                writer.as_slice(),
                i64::from(index),
                seq as i64,
                fp.as_slice(),
                verdict.to_u8(),
                observed as i64
            ])
        })
        .map(drop)
        .map_err(db)
}

fn holds(statements: &mut Statements<'_>, cond: &Cond<'_>) -> Result<bool, CandidateError> {
    let statement = statements.get()?;
    bind_all(statement, &[&cond.namespace.as_slice(), &cond.key])?;
    let mut rows = statement.raw_query();
    let Some(row) = rows.next().map_err(db)? else {
        return Ok(slot::holds(cond.tag, cond.expected, None));
    };
    // Reading existing data is not evidence that the candidate cannot fit.
    let value = row
        .get_ref(0)
        .map_err(|_| corrupt())?
        .as_blob()
        .map_err(|_| corrupt())?;
    Ok(slot::holds(cond.tag, cond.expected, Some(value)))
}

// Test-only crash injection: aborts a dataset's next commit after N native writes (pre-COMMIT rolls back via Tx drop).
pub(crate) struct Cut(Option<usize>);

impl Cut {
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    pub(crate) fn at(&mut self) -> Result<(), Fail> {
        match &mut self.0 {
            Some(0) => Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the commit was cut by the test's crash injection",
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    pub(crate) fn arm(dataset: [u8; 16], writes: usize) {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|(at, _)| *at != dataset);
        armed.push((dataset, writes));
    }

    pub(super) fn take(dataset: [u8; 16]) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = armed.iter().position(|(at, _)| *at == dataset)?;
        Some(armed.swap_remove(at).1)
    }
}

pub(crate) struct Engine {
    dataset: [u8; 16],
    atomic_domain: [u8; 16],
    authority: [u8; 16],
    budget: usize,
    connection: Mutex<Conn>,
    reader: Option<Mutex<Conn>>,
    pub(crate) memory: bool,
}

// `migrate::make_private` has made an existing file private by now; one that is loose here appeared or changed since.
#[cfg(unix)]
fn check_private_mode(path: &std::path::Path, must_exist: bool) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) if !must_exist => return Ok(()),
        Err(error) => return Err(crate::cold::create_failed(&error)),
    };
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "CONFIG: the SQLite governance store file must not be group- or world-accessible (expected mode 0600)",
        ));
    }
    Ok(())
}

impl Engine {
    #[cfg(test)]
    pub(crate) fn open(settings: &Settings, budget: usize, mint: Mint<'_>) -> Result<Self, Fail> {
        let location = settings.location()?;
        Self::open_location(settings, budget, mint, &location)
    }

    pub(crate) fn open_location(
        settings: &Settings,
        budget: usize,
        mint: Mint<'_>,
        location: &schema::Location,
    ) -> Result<Self, Fail> {
        let unknown = |text: &'static str| Fail::refused_because(refused::R_VERSION, text);
        let path = &location.path;
        let name = path.to_str().ok_or_else(|| {
            Fail::refused_because(refused::R_CONFIG, "db_path is not valid UTF-8")
        })?;
        #[cfg(unix)]
        if name != ":memory:" {
            if location.create {
                use std::os::unix::fs::OpenOptionsExt;
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                {
                    Ok(file) => {
                        drop(file);
                        check_private_mode(path, true)?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        check_private_mode(path, true)?;
                    }
                    Err(error) => return Err(crate::cold::create_failed(&error)),
                }
            } else {
                check_private_mode(path, false)?;
            }
        }
        let mut flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if name == ":memory:" || (cfg!(not(unix)) && location.create) {
            flags |= rusqlite::OpenFlags::SQLITE_OPEN_CREATE;
        }
        let mut c = Connection::open_with_flags(name, flags).map_err(db)?;
        c.busy_timeout(std::time::Duration::from_millis(settings.busy_timeout_ms))
            .map_err(db)?;
        c.execute_batch(schema::FULL_FSYNC).map_err(db)?;
        let tx = c
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db)?;
        let present: i64 = tx
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let ids = if present == 0 {
            if !schema::uninitialized(&tx).map_err(unread)? {
                return Err(unknown("UNKNOWN: this SQLite file holds no busbar store this build knows; nothing was written"));
            }
            let mut ids = [[0; 16]; 3];
            for id in &mut ids {
                *id = mint().map_err(|e| Fail::failed_because(failed::F_UNAVAILABLE, e))?;
            }
            tx.execute_batch(schema::DDL).map_err(db)?;
            schema::insert_meta(&tx, &ids).map_err(db)?;
            schema::install_empty_origin(&tx).map_err(unread)?;
            ids
        } else {
            const FOREIGN: &str =
                "UNKNOWN: not a canonical SQLite dataset of this build; nothing was written";
            // A read that failed is a failure of this file, not evidence that it is foreign.
            let current = schema::current_schema(&tx).map_err(|e| match e {
                schema::Error::Busy(_) | schema::Error::Unavailable(_) => unread(e),
                _ => unknown(FOREIGN),
            })?;
            if !current {
                return Err(unknown(FOREIGN));
            }
            let mut ids = [[0; 16]; 3];
            for (id, key) in ids.iter_mut().zip(schema::IDENTITY_KEYS) {
                *id = tx
                    .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
                    // SQLite's own failure is FAILED with its reason; a missing or mistyped row is inconsistent state.
                    .map_err(|e| match e.sqlite_error_code() {
                        Some(_) => db(e),
                        None => corrupt(),
                    })?;
                if *id == [0; 16] {
                    return Err(corrupt());
                }
            }
            ids
        };
        tx.commit().map_err(db)?;
        let memory: bool = c
            .query_row(
                "SELECT file = '' FROM pragma_database_list WHERE name='main'",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let mode =
            schema::set_journal_mode(&c, memory, settings.busy_timeout_ms).map_err(unread)?;
        if !memory {
            c.execute_batch("PRAGMA journal_size_limit = 67108864;")
                .map_err(db)?;
        }
        c.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=FAST;")
            .map_err(db)?;
        let sync: i64 = c
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .map_err(db)?;
        if sync != 2 || (!memory && mode != "wal") || (memory && mode != "memory") {
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "SQLite durability configuration not effective",
            ));
        }
        c.set_prepared_statement_cache_capacity(STATEMENTS);
        let reader = if memory {
            None
        } else {
            let r = Connection::open_with_flags(
                name,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(db)?;
            r.busy_timeout(std::time::Duration::from_millis(settings.busy_timeout_ms))
                .map_err(db)?;
            r.execute_batch("PRAGMA query_only=ON").map_err(db)?;
            r.set_prepared_statement_cache_capacity(STATEMENTS);
            Some(Mutex::new(Conn {
                sqlite: r,
                scratch: Scratch::default(),
            }))
        };
        Ok(Self {
            dataset: ids[0],
            atomic_domain: ids[1],
            authority: ids[2],
            budget,
            connection: Mutex::new(Conn {
                sqlite: c,
                scratch: Scratch::default(),
            }),
            reader,
            memory,
        })
    }

    // Durability is always DUR_LOCAL; this store never declares ephemeral capability.
    pub(crate) fn info_rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.authority,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_LOCAL,
        }
    }

    #[cfg(test)]
    pub(crate) fn connection(&self) -> MutexGuard<'_, Conn> {
        self.guard().expect("the connection")
    }

    fn guard(&self) -> Result<MutexGuard<'_, Conn>, Fail> {
        self.connection.lock().map_err(|_| {
            Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the SQLite connection is unusable after a panic in an earlier entry",
            )
        })
    }

    fn read_guard(&self) -> Result<MutexGuard<'_, Conn>, Fail> {
        self.reader
            .as_ref()
            .unwrap_or(&self.connection)
            .lock()
            .map_err(|_| {
                Fail::failed_because(
                    failed::F_UNAVAILABLE,
                    "the SQLite connection is unusable after a panic in an earlier entry",
                )
            })
    }

    pub(crate) fn admit(&self, size: usize) -> Result<(), Fail> {
        if size > self.budget {
            return Err(invalid("request exceeds the configured input_budget_bytes"));
        }
        Ok(())
    }

    fn bind(&self, dataset: [u8; 16]) -> Result<(), Fail> {
        if dataset == self.dataset {
            Ok(())
        } else {
            Err(invalid(
                "request names a dataset this instance did not open",
            ))
        }
    }

    // First statement of a transaction opens the snapshot and samples SQLite UTC atomically.
    fn now(c: &Connection) -> Result<u64, Fail> {
        let now: i64 = c
            .prepare_cached(OBSERVE)
            .and_then(|mut s| s.query_row([], |r| r.get(0)))
            .map_err(db)?;
        u64::try_from(now).map_err(|_| {
            Fail::failed_because(
                failed::F_INTERNAL,
                "the store clock (the host clock) reads before 1970",
            )
        })
    }

    pub(crate) fn clock_rec(&self, dataset: [u8; 16]) -> Result<wire::ClockRec, Fail> {
        self.bind(dataset)?;
        let c = self.read_guard()?;
        if !c.is_autocommit() {
            run(&c, "ROLLBACK").map_err(db)?;
        }
        Ok(wire::ClockRec {
            observed_at: Self::now(&c)?,
            authority: self.authority,
        })
    }

    pub(crate) fn read_values(&self, read: &Read<'_>, out: &mut Values) -> Result<(), Fail> {
        self.bind(read.dataset)?;
        let mut c = self.read_guard()?;
        let tx = Tx::begin(&mut c.sqlite, DEFERRED).map_err(db)?;
        let now = Self::now(&tx)?;
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        if !permits(&read.guard, now)? {
            out.done(&done(wire::READ_TIME_GUARD_FAILED))?;
            return Ok(());
        }
        out.done(&done(wire::READ_VALUES))?;
        if read.count() == 0 {
            return Ok(());
        }
        let mut statement = tx.prepare_cached(GET).map_err(db)?;
        for (namespace, key) in read.addresses() {
            with_value(&mut statement, namespace, key, |value| out.value(value))?;
        }
        Ok(())
    }

    pub(crate) fn scan_rows(&self, scan: &Scan<'_>, out: &mut Rows) -> Result<(), Fail> {
        // Reject unknown flags before binding dataset.
        if scan.unknown_flags {
            return Err(Bad::Malformed.fail());
        }
        self.bind(scan.dataset)?;
        let (prefix, after) = (scan.prefix, scan.after);
        let (allow_change, pinned) = (scan.allow_change, scan.pinned);
        let max_rows = usize::try_from(scan.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(scan.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let mut c = self.read_guard()?;
        let Conn { sqlite, scratch } = &mut *c;
        let scratch = Reused(scratch);
        let Scratch { page, rows, .. } = &mut *scratch.0;
        let tx = Tx::begin(sqlite, DEFERRED).map_err(db)?;
        let g = {
            let mut get = tx.prepare_cached(GET).map_err(db)?;
            generation(&mut get, scan.namespace)?
        };
        if !allow_change && pinned && scan.generation != g {
            drop(tx);
            drop(scratch);
            drop(c);
            out.done(&wire::ScanDone {
                code: wire::SCAN_STALE,
                continuation: wire::SCAN_EXHAUSTED,
                generation: g,
            })?;
            return Ok(());
        }
        let (bound, statement) = match after {
            Some(after) if after >= prefix => (after, SCAN_AFTER),
            _ => (prefix, SCAN_FROM),
        };
        let mut stmt = tx.prepare_cached(statement).map_err(db)?;
        let mut cursor = stmt
            .query(params![scan.namespace.as_slice(), bound])
            .map_err(db)?;
        // Stage rows before emitting SCAN_DONE (which carries continuation state) into the reused secure page.
        let mut used = 0usize;
        let mut encoded = room(std::mem::size_of::<wire::ScanDone>());
        let mut more = false;
        while let Some(row) = cursor.next().map_err(db)? {
            let key = row
                .get_ref(0)
                .map_err(|_| corrupt())?
                .as_blob()
                .map_err(|_| corrupt())?;
            if !key.starts_with(prefix) {
                break;
            }
            let value = row
                .get_ref(1)
                .map_err(|_| corrupt())?
                .as_blob()
                .map_err(|_| corrupt())?;
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            let row_size = size
                .checked_add(std::mem::size_of::<wire::RowRec>())
                .map_or(usize::MAX, room);
            if rows.len() == max_rows || size > max_bytes - used || row_size > OUT_MAX - encoded {
                more = true;
                break;
            }
            rows.try_reserve(1).map_err(|_| limit())?;
            let key_len = u32::try_from(key.len()).map_err(|_| limit())?;
            let start = page.len();
            page.extend(key).map_err(|_| limit())?;
            page.extend(value).map_err(|_| limit())?;
            rows.push((key_len, start, page.len()));
            used += size;
            encoded += row_size;
        }
        // A final row needs no cursor. Once a following row is observed, make room
        // for NEXT, rolling back the last staged row if its cursor would overflow.
        if more {
            while let Some(&(key_len, start, stop)) = rows.last() {
                if room(key_len as usize) <= OUT_MAX - encoded {
                    break;
                }
                encoded -= room(std::mem::size_of::<wire::RowRec>() + stop - start);
                rows.pop();
                page.truncate(start);
            }
        }
        // End the snapshot before writing the reply; Reused wipes the secure page on every exit.
        drop(cursor);
        drop(stmt);
        drop(tx);
        if more && rows.is_empty() {
            return Err(invalid(
                "one row is larger than the scan's max_bytes or encoded reply limit, so no page can hold it",
            ));
        }
        out.done(&wire::ScanDone {
            code: wire::SCAN_PAGE,
            continuation: if more {
                wire::SCAN_CONTINUE
            } else {
                wire::SCAN_EXHAUSTED
            },
            generation: g,
        })?;
        let count = rows.len();
        for (i, &(key_len, start, stop)) in rows.iter().enumerate() {
            let tail = page.as_slice().get(start..stop).ok_or_else(corrupt)?;
            let (key, value) = tail.split_at(key_len as usize);
            out.row(key, value)?;
            if more && i + 1 == count {
                out.next(key)?;
            }
        }
        Ok(())
    }

    // `fp` is the request fingerprint a slot row records: a slotted commit needs one, a self-fenced commit has none.
    pub(crate) fn commit_candidate(
        &self,
        c: &slot::Commit<'_>,
        fp: Option<[u8; 32]>,
    ) -> Result<wire::Committed, Fail> {
        let slotted = match c.head.slot {
            CommitSlot::Slotted { slot: index, seq } => Some((index, seq, fp.ok_or_else(corrupt)?)),
            CommitSlot::SelfFenced => None,
        };
        // BEGIN IMMEDIATE locks the entire database; only mutated namespaces need generation advances.
        let mutated_namespaces = slot::try_prelude_order(
            c.mutations
                .iter()
                .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
        )
        .map_err(|_| limit())?;
        self.bind(c.head.id.dataset)?;
        let mut cut = Cut::take(self.dataset);
        let mut conn = self.guard()?;
        let Conn { sqlite, scratch } = &mut *conn;
        let scratch = Reused(scratch);
        let Scratch {
            advances, bound, ..
        } = &mut *scratch.0;
        let tx = Tx::begin(sqlite, IMMEDIATE).map_err(db)?;
        let mut st = Statements::new(&tx);
        let now = Self::now(&tx)?;
        let answer = |code: u32| wire::Committed {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        let writer = c.head.id.writer;
        // Replay, STALE, and OPID_CONFLICT write nothing; dropping `tx` rolls back the empty transaction.
        if let Some((index, seq, fp)) = slotted {
            let row = slot_row(&tx, writer, index)?;
            match slot::judge(row.as_ref(), seq, &fp) {
                Judgement::Fresh => {}
                Judgement::Stale => {
                    return Ok(answer(wire::COMMIT_STALE));
                }
                Judgement::OpIdConflict => {
                    return Ok(answer(wire::COMMIT_OPID_CONFLICT));
                }
                Judgement::Replay => {
                    let row = row.ok_or_else(corrupt)?;
                    return Ok(row.replay(self.authority));
                }
            }
        }
        // Fence failures write nothing, not even the slot row.
        for fence in &c.head.fences {
            let held = match holds(&mut st, fence) {
                Ok(held) => held,
                Err(error) => {
                    drop(st);
                    return finish_candidate_error(
                        tx,
                        error,
                        answer(wire::COMMIT_CAPACITY_REFUSED),
                    );
                }
            };
            if !held {
                return Ok(answer(wire::COMMIT_FENCED));
            }
        }
        let mut verdict = if permits(&c.head.guard, now)? {
            None
        } else {
            Some(Verdict::TimeGuard)
        };
        if verdict.is_none() {
            for predicate in &c.predicates {
                let held = match holds(&mut st, predicate) {
                    Ok(held) => held,
                    Err(error) => {
                        drop(st);
                        return finish_candidate_error(
                            tx,
                            error,
                            answer(wire::COMMIT_CAPACITY_REFUSED),
                        );
                    }
                };
                if !held {
                    verdict = Some(Verdict::Conflict);
                    break;
                }
            }
        }
        if let Some(verdict) = verdict {
            // Slotted no-effect verdicts persist only the slot row; self-fenced commits write nothing.
            if let Some((index, seq, fp)) = slotted {
                cut.at()?;
                record(&tx, writer, index, seq, &fp, verdict, now)?;
                cut.at()?;
                drop(st);
                tx.commit().map_err(db)?;
                cut.at()?;
            }
            return Ok(answer(verdict.code()));
        }
        advances
            .try_reserve_exact(mutated_namespaces.len())
            .map_err(|_| limit())?;
        for &(ns, _) in &mutated_namespaces {
            let next = generation(st.get()?, ns)?
                .checked_add(1)
                .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
            advances.push(next);
        }
        if let Some((index, seq, fp)) = slotted {
            cut.at()?;
            record(&tx, writer, index, seq, &fp, Verdict::Applied, now)?;
        }
        for m in &c.mutations {
            cut.at()?;
            match apply(&mut st, bound, m) {
                Ok(()) => {}
                Err(error) => {
                    drop(st);
                    return finish_candidate_error(
                        tx,
                        error,
                        answer(wire::COMMIT_CAPACITY_REFUSED),
                    );
                }
            }
        }
        for (&(ns, _), &next) in mutated_namespaces.iter().zip(advances.iter()) {
            cut.at()?;
            put(&mut st, wire::GENERATION_NS, &ns, &next.to_le_bytes())?;
        }
        cut.at()?;
        drop(st);
        // A COMMIT error can be ambiguous. Never turn it into a false refusal: it is FAILED, and core reads back.
        tx.commit().map_err(db)?;
        cut.at()?;
        Ok(answer(wire::COMMIT_APPLIED))
    }
}

/// Only candidate binding and PUT row construction retain native size identity. Static SQL preparation,
/// existing-row reads, slot/generation bookkeeping and COMMIT do not enter this classifier.
#[derive(Debug)]
pub(crate) enum CandidateError {
    Native(rusqlite::Error),
    Capacity,
    Other(Fail),
}

impl From<Fail> for CandidateError {
    fn from(error: Fail) -> Self {
        Self::Other(error)
    }
}

fn bind_all(
    statement: &mut rusqlite::Statement<'_>,
    values: &[&dyn rusqlite::ToSql],
) -> Result<(), CandidateError> {
    for (index, value) in values.iter().enumerate() {
        statement
            .raw_bind_parameter(index + 1, *value)
            .map_err(CandidateError::Native)?;
    }
    Ok(())
}

// Pre-COMMIT only: explicit rollback failure must remain an error even if Drop later rolls back.
fn finish_candidate_error(
    tx: Tx<'_>,
    error: CandidateError,
    answer: wire::Committed,
) -> Result<wire::Committed, Fail> {
    match error {
        CandidateError::Capacity => {
            tx.rollback()?;
            Ok(answer)
        }
        CandidateError::Native(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::TooBig) => {
            tx.rollback()?;
            Ok(answer)
        }
        CandidateError::Native(e) => Err(db(e)),
        CandidateError::Other(e) => Err(e),
    }
}

fn apply(
    statements: &mut Statements<'_>,
    bound: &mut Vec<u8>,
    m: &Mut<'_>,
) -> Result<(), CandidateError> {
    match m.tag {
        wire::MUTATION_PUT => {
            if !scan_row_fits(m.key.len(), m.value.len()) {
                return Err(CandidateError::Capacity);
            }
            let statement = statements.put()?;
            bind_all(statement, &[&m.namespace.as_slice(), &m.key, &m.value])?;
            // `records` has no triggers or computed columns, so TooBig here is strictly candidate row size.
            statement
                .raw_execute()
                .map(drop)
                .map_err(CandidateError::Native)
        }
        wire::MUTATION_DELETE => {
            let statement = statements.delete()?;
            bind_all(statement, &[&m.namespace.as_slice(), &m.key])?;
            statement
                .raw_execute()
                .map(drop)
                .map_err(|e| CandidateError::Other(db(e)))
        }
        // Per-writer slot cleanup; decode guarantees a 16-byte writer prefix.
        wire::MUTATION_DELETE_RANGE if m.namespace == wire::SLOT_NS => {
            let writer = <[u8; 16]>::try_from(m.key).map_err(|_| corrupt())?;
            cached(statements.c, &mut statements.slots_close, SLOTS_CLOSE)?
                .execute([writer.as_slice()])
                .map(drop)
                .map_err(|e| CandidateError::Other(db(e)))
        }
        wire::MUTATION_DELETE_RANGE => {
            // SQLite cannot hold a key with a byte length above i64::MAX, so none can match.
            match i64::try_from(m.exact_length) {
                Ok(length) => apply_range(statements, m.namespace, m.key, length, bound).map(drop),
                Err(_) => Ok(()),
            }
        }
        _ => Err(corrupt().into()),
    }
}

#[cfg(test)]
#[path = "tests/observation_tests.rs"]
mod observation_tests;
