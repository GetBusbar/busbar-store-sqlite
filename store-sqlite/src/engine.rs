// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ENGINE: the store's whole logic over one SQLite file, with no `Host` in it (the kind impl in `door.rs` hands
//! it the request bytes and the candidate fingerprint; the clock is SQLite's own `unixepoch()`, sampled by the same
//! statement that opens the snapshot). A store is a driver (IF §8.1): it runs M1 (STORE-TRANSACTIONS §2.5) and
//! reports facts. It decodes no control record and knows no writer, epoch or closure; core fences, judges and retries.
//!
//! Every entry takes the one connection's mutex and runs in one SQLite transaction (DEFERRED for a read or scan,
//! IMMEDIATE for a commit, which serializes writers and is M1 step 0). Slot rows (G1) live in `slots`, never in
//! `records`, so a read or scan of `SLOT_NS` sees an ordinary empty namespace (N11). Generation records (G2) live in
//! `GENERATION_NS` of `records`, written only here and never by a mutation. Candidate bindings or PUT rows that
//! SQLite cannot represent may answer capacity only after acknowledged full rollback. Other errors are FAILED;
//! in particular, a COMMIT error can be ambiguous and is never capacity or a persisted verdict.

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

/// Maximum encoded reply, shared with the door's declared answer bound (`max_out`).
pub(crate) const OUT_MAX: usize = 16 << 20;

/// Whether a single `(key, value)` row fits in a one-row scan page with continuation space.
pub(crate) fn scan_row_fits(key_len: usize, value_len: usize) -> bool {
    if key_len > OUT_MAX || value_len > OUT_MAX || u32::try_from(key_len).is_err() {
        return false;
    }
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let row = room(std::mem::size_of::<wire::RowRec>() + key_len + value_len);
    let next = room(key_len);
    done + row + next <= OUT_MAX
}

/// A source of nonzero 16-byte identities (`h.random`).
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
// Keys sharing a prefix form one contiguous run in BLOB (memcmp) order that starts at the prefix itself, and
// `key>=prefix` also excludes every non-BLOB key, so the scan seeks to the run on the primary key and stops at its
// first key outside the prefix. `namespace=+?1`, not `namespace=?1` (WASTE-STORES W14 r5): unary + keeps the bound
// value out of planning, so a cached scan statement is never recompiled when its bindings are cleared.
pub(crate) const SCAN_FROM: &str =
    "SELECT key,value FROM records WHERE namespace=+?1 AND key>=?2 ORDER BY key";
pub(crate) const SCAN_AFTER: &str =
    "SELECT key,value FROM records WHERE namespace=+?1 AND key>?2 ORDER BY key";
const OBSERVE: &str = "SELECT unixepoch() FROM meta WHERE key='dataset'";
const SLOT_ROW: &str = "SELECT seq,fp,verdict,observed FROM slots WHERE writer=?1 AND slot=?2";
const SLOT_RECORD: &str = "INSERT INTO slots VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(writer,slot) DO UPDATE SET seq=excluded.seq, fp=excluded.fp, verdict=excluded.verdict, observed=excluded.observed";
const SLOTS_CLOSE: &str = "DELETE FROM slots WHERE writer=?1";
// rusqlite's `Transaction` parses its BEGIN/COMMIT/ROLLBACK text on every use. `Tx` runs the very same statements
// from the cache and keeps the same rules: begin on construction, roll back on drop while a transaction is still
// open (including after a failed COMMIT), never nest (`&mut`).
const DEFERRED: &str = "BEGIN DEFERRED";
const IMMEDIATE: &str = "BEGIN IMMEDIATE";

/// Every statement above, plus BEGIN DEFERRED/IMMEDIATE, COMMIT and ROLLBACK, stays cached at once: rusqlite's
/// default of 16 would evict and re-parse.
const STATEMENTS: usize = 32;

/// Stack storage for the common prefix successor; longer bounds use the connection's reused buffer.
const BOUND: usize = 64;

/// The one connection and the buffers its entries reuse, under the same mutex.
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

/// Per-entry staging, reused by every entry and empty between entries ([`Reused`] empties it).
#[derive(Default)]
struct Scratch {
    /// A scan page's ROW tails (key then value), back to back; wiped as it is released.
    page: SecureVec,
    /// Each staged row: its key length and its tail's span in `page`.
    rows: Vec<(u32, usize, usize)>,
    /// A commit's next generation per mutated namespace.
    advances: Vec<u64>,
    /// A range delete's prefix successor when it exceeds the stack buffer.
    bound: Vec<u8>,
}

/// The scratch for one entry: emptied (the page wiped) when the entry ends, on every path, and retained for what
/// the next entry may reuse. Capacity follows admitted request/page high-water marks.
struct Reused<'s>(&'s mut Scratch);

impl Drop for Reused<'_> {
    fn drop(&mut self) {
        let s = &mut *self.0;
        s.page.clear();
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

/// A commit's record lookup, PUT and DELETE statements, each taken from the cache once per commit, on first use
/// (rusqlite keys every statement it hands out by a fresh `Arc<str>`, and a cache round trip per condition, effect
/// or generation is that much work again).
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

/// A SQLite error as FAILED: BUSY or LOCKED is contention (F_BUSY), anything else the backend being unavailable.
/// SQLite's own text (it names a cause and at most a table or column, never a stored value) is the diagnostic.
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

/// A catalogue or meta read that failed while a file is classified or initialised: preserves SQLite
/// diagnostics for Busy/Unavailable, maps Corrupt to F_INTERNAL and Bounds to F_LIMIT.
fn unread(e: schema::Error) -> Fail {
    match e {
        schema::Error::Busy(text) => Fail::failed_because(failed::F_BUSY, text),
        schema::Error::Unavailable(text) => Fail::failed_because(failed::F_UNAVAILABLE, text),
        schema::Error::Corrupt => corrupt(),
        schema::Error::Bounds => limit(),
        schema::Error::Unsupported | schema::Error::Changed => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the SQLite catalogue or meta rows could not be read or written",
        ),
    }
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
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

/// Look one record up and hand its stored bytes, borrowed from the row, to `f`.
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

/// The generation of `ns`: the nonzero record `commit` keeps for it, or 0 when it was never mutated (`get` is
/// the record lookup).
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

/// The (writer, slot) row. A missing row is `None`.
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

/// One FENCE or PREDICATE against the pre-mutation state (a condition on `GENERATION_NS` names the namespace whose
/// generation record it reads: the plain lookup, since the record sits in that namespace).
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

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes (the slot row, each mutation, each
/// generation, COMMIT), as a killed process cuts it. A cut before COMMIT leaves the transaction uncommitted and the
/// dropped `Tx` rolls it back, which is what SQLite makes of a killed process's open transaction; a cut after COMMIT
/// loses only the answer. Outside `cfg(test)` nothing can arm one and every commit runs whole.
pub(crate) struct Cut(Option<usize>);

impl Cut {
    /// The cut armed for this dataset's next commit; taking it disarms it.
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

    /// The commit is about to make its next native write (after COMMIT: to answer). FAILED when it is cut here,
    /// every write the cut was armed with having been made.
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

/// The armed cuts, per dataset (tests only).
#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    /// Arms `dataset`'s next commit to be cut after `writes` of its native writes.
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

/// One opened dataset: its three facts and its connection.
pub(crate) struct Engine {
    dataset: [u8; 16],
    atomic_domain: [u8; 16],
    authority: [u8; 16],
    /// The most request bytes one entry accepts (`input_budget_bytes`; `usize::MAX` = host admission only).
    budget: usize,
    connection: Mutex<Conn>,
    pub(crate) memory: bool,
}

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

/// Refuses an existing store file that is group- or world-accessible (REFUSED R_CONFIG). `opened` runs it before the
/// 1.5.5 data step, so such a file is refused with nothing written; a missing file and `:memory:` pass.
pub(crate) fn check_existing_private(location: &schema::Location) -> Result<(), Fail> {
    #[cfg(unix)]
    if location.path != std::path::Path::new(":memory:") {
        check_private_mode(&location.path, false)?;
    }
    #[cfg(not(unix))]
    let _ = location;
    Ok(())
}

impl Engine {
    /// Opens (creating when empty) the native file the settings name and checks its durability posture. The 1.5.5
    /// data step has already run (`migrate::run_location`); a file that is not this build's schema is refused, nothing written.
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
                    Ok(file) => drop(file),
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
        let mode: String = c
            .query_row(
                if memory {
                    "PRAGMA journal_mode=MEMORY"
                } else {
                    "PRAGMA journal_mode=WAL"
                },
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        if !memory {
            c.execute_batch("PRAGMA journal_size_limit = 67108864;")
                .map_err(db)?;
        }
        c.execute_batch("PRAGMA synchronous=FULL").map_err(db)?;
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
        Ok(Self {
            dataset: ids[0],
            atomic_domain: ids[1],
            authority: ids[2],
            budget,
            connection: Mutex::new(Conn {
                sqlite: c,
                scratch: Scratch::default(),
            }),
            memory,
        })
    }

    /// The `info` answer's record: the facts of this opened dataset (IF §8.1). The durability is DUR_LOCAL
    /// whatever the path: `FB_EPHEMERAL` is a static fact and this store does not declare it.
    pub(crate) fn info_rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.authority,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_LOCAL,
        }
    }

    /// The connection, for the tests that look at the file the engine serves.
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

    /// SQLite's UTC. The first statement of a transaction establishes the snapshot and samples this clock together;
    /// never sample an external clock and then queue for a native transaction.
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

    /// `clock`: the authoritative UTC for the dataset.
    pub(crate) fn clock_rec(&self, dataset: [u8; 16]) -> Result<wire::ClockRec, Fail> {
        self.bind(dataset)?;
        let c = self.guard()?;
        if !c.is_autocommit() {
            run(&c, "ROLLBACK").map_err(db)?;
        }
        Ok(wire::ClockRec {
            observed_at: Self::now(&c)?,
            authority: self.authority,
        })
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
    pub(crate) fn read_values(&self, read: &Read<'_>, out: &mut Values) -> Result<(), Fail> {
        self.bind(read.dataset)?;
        let mut c = self.guard()?;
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

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
    pub(crate) fn scan_rows(&self, scan: &Scan<'_>, out: &mut Rows) -> Result<(), Fail> {
        // A flag no scan defines is a malformed request, judged before the dataset is bound.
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
        let mut c = self.guard()?;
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
        // SCAN_DONE precedes the rows, so stage each key and value together as the ROW tail.
        // Stage tails in the connection's reused secure page.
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

    /// `commit`: STORE-TRANSACTIONS §2.5 M1, one IMMEDIATE transaction. `fp` is the candidate's fingerprint (the
    /// digest of the request bytes); the store's UTC is SQLite's own.
    pub(crate) fn commit_candidate(
        &self,
        c: &slot::Commit<'_>,
        fp: [u8; 32],
    ) -> Result<wire::Committed, Fail> {
        // BEGIN IMMEDIATE locks the entire database. Only mutated namespaces need a
        // per-namespace entry, to advance each generation once after the verdict checks.
        let mutated_namespaces = slot::try_prelude_order(
            c.mutations
                .iter()
                .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
        )
        .map_err(|_| limit())?;
        // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        // The native conformance subject's crash injection (tests only): see [`Cut`].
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
        // Step 2: the slot record. IMMEDIATE already serializes writers, so the row read is the row written.
        // Replay, STALE and OPID_CONFLICT each write nothing (the drop rolls the empty transaction back).
        if let CommitSlot::Slotted { slot: index, seq } = c.head.slot {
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
        // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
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
        // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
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
        let seq = match c.head.slot {
            CommitSlot::Slotted { seq, .. } => seq,
            CommitSlot::SelfFenced => 0,
        };
        if let Some(verdict) = verdict {
            // A recorded no-effect verdict commits only its slot row; a self-fenced one writes nothing.
            if let CommitSlot::Slotted { slot: index, .. } = c.head.slot {
                cut.at()?;
                record(&tx, writer, index, seq, &fp, verdict, now)?;
                cut.at()?;
                drop(st);
                tx.commit().map_err(db)?;
                cut.at()?;
            }
            return Ok(answer(verdict.code()));
        }
        // Step 5: every namespace's next generation, checked before any effect.

        advances
            .try_reserve_exact(mutated_namespaces.len())
            .map_err(|_| limit())?;
        for &(ns, _) in &mutated_namespaces {
            let next = generation(st.get()?, ns)?
                .checked_add(1)
                .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
            advances.push(next);
        }
        // Step 6: the slot record, then the effects, then the generations, all in this transaction.
        if let CommitSlot::Slotted { slot: index, .. } = c.head.slot {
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
    Other(Fail),
}

impl From<Fail> for CandidateError {
    fn from(error: Fail) -> Self {
        Self::Other(error)
    }
}

/// Binds every parameter of `statement` from the candidate; a binding SQLite refuses keeps its native identity.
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

/// Called only before either COMMIT path. A failed explicit rollback stays failure even if Drop's
/// best-effort cleanup later succeeds. A lost capacity output likewise does not deliver a decision.
fn finish_candidate_error(
    tx: Tx<'_>,
    error: CandidateError,
    answer: wire::Committed,
) -> Result<wire::Committed, Fail> {
    match error {
        CandidateError::Native(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::TooBig) => {
            tx.rollback()?;
            Ok(answer)
        }
        CandidateError::Native(e) => Err(db(e)),
        CandidateError::Other(e) => Err(e),
    }
}

/// One mutation's effect against the transaction's own state (a `DeleteRange` selects its keys now; `bound` holds
/// a long prefix's successor).
fn apply(
    statements: &mut Statements<'_>,
    bound: &mut Vec<u8>,
    m: &Mut<'_>,
) -> Result<(), CandidateError> {
    match m.tag {
        wire::MUTATION_PUT => {
            let statement = statements.put()?;
            bind_all(statement, &[&m.namespace.as_slice(), &m.key, &m.value])?;
            // The admitted records schema has no triggers or computed columns: this statement binds
            // the candidate namespace/key/value and builds precisely its replacement record.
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
        // G1: the store's per-writer delete of every slot row. The decode guarantees a 16-byte writer prefix (G2).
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
        // The decode admits only the three mutation tags.
        _ => Err(corrupt().into()),
    }
}

#[cfg(test)]
#[path = "tests/observation_tests.rs"]
mod observation_tests;
