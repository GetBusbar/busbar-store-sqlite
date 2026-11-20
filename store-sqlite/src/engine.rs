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

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::kinds::store::plumbing::{
    self as slot, CommitErr, CommitSlot, Cond, Judgement, Mut, SlotRow, Verdict,
};
use busbar_plugin_abi::records::{tag, Rec, RecErr, Records, Writer};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::store as wire;
use rusqlite::{params, Connection};

use crate::schema::{self, PHYSICAL_VERSION};
use crate::settings::Settings;

/// A source of nonzero 16-byte identities (`h.random`).
pub(crate) type Mint<'a> = &'a mut dyn FnMut() -> Result<[u8; 16], String>;

const GET: &str = "SELECT value FROM records WHERE namespace=?1 AND key=?2";
const PUT: &str = "INSERT INTO records VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value";
const DELETE: &str = "DELETE FROM records WHERE namespace=?1 AND key=?2";
// Range deletes keep the exact `substr`/`length` filter and add the bounds it implies for every key it can match
// (a BLOB starting with the prefix lies in `[prefix, successor)`), so SQLite seeks the run instead of visiting the
// whole namespace. Same rows deleted, by construction.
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
const OBSERVE: &str = "SELECT unixepoch()";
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

/// The largest prefix `successor` bounds (a longer one scans from the prefix to the end of the namespace).
const BOUND: usize = 64;

struct Tx<'c>(&'c Connection);

fn run(c: &Connection, statement: &str) -> rusqlite::Result<()> {
    c.prepare_cached(statement)?.execute([]).map(drop)
}

impl<'c> Tx<'c> {
    fn begin(c: &'c mut Connection, begin: &str) -> rusqlite::Result<Self> {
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
fn db(e: rusqlite::Error) -> Fail {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => Fail::failed(failed::F_BUSY),
        _ => Fail::failed(failed::F_UNAVAILABLE),
    }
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

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, Fail> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// Nothing may follow.
fn end(recs: &mut Records<'_>) -> Result<(), Fail> {
    match next(recs)? {
        None => Ok(()),
        Some(rec) => Err(RecErr::Unknown(rec.tag).into()),
    }
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

fn stage<T>(into: &mut Vec<T>, item: T) -> Result<(), Fail> {
    into.try_reserve(1).map_err(|_| limit())?;
    into.push(item);
    Ok(())
}

/// The least BLOB above every BLOB that starts with `prefix`, written into `out`; `None` when no such bound exists
/// (empty or all-0xFF prefix) or it does not fit `out`.
fn successor<'a>(prefix: &[u8], out: &'a mut [u8; BOUND]) -> Option<&'a [u8]> {
    let end = prefix.iter().rposition(|b| *b != 0xFF)?;
    let bound = out.get_mut(..=end)?;
    bound.copy_from_slice(&prefix[..=end]);
    bound[end] += 1;
    Some(bound)
}

pub(crate) fn delete_range(
    c: &Connection,
    ns: [u8; 16],
    prefix: &[u8],
    length: i64,
) -> Result<usize, CandidateError> {
    let mut upper = [0; BOUND];
    let n = i64::try_from(prefix.len()).unwrap_or(i64::MAX);
    match successor(prefix, &mut upper) {
        Some(upper) => candidate_statement(
            c,
            DELETE_RANGE_WITHIN,
            &[&ns.as_slice(), &n, &prefix, &length, &upper],
        )?
        .raw_execute(),
        None => candidate_statement(
            c,
            DELETE_RANGE_FROM,
            &[&ns.as_slice(), &n, &prefix, &length],
        )?
        .raw_execute(),
    }
    .map_err(|e| CandidateError::Other(db(e)))
}

/// Look one record up and hand its stored bytes, borrowed from the row, to `f`.
fn with_value<T>(
    c: &Connection,
    ns: [u8; 16],
    key: &[u8],
    f: impl FnOnce(Option<&[u8]>) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let mut statement = c.prepare_cached(GET).map_err(db)?;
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

/// The generation of `ns`: the nonzero record `commit` keeps for it, or 0 when it was never mutated.
fn generation(c: &Connection, ns: [u8; 16]) -> Result<u64, Fail> {
    with_value(c, wire::GENERATION_NS, &ns, |v| {
        let Some(v) = v else {
            return Ok(0);
        };
        match u64::from_le_bytes(v.try_into().map_err(|_| corrupt())?) {
            0 => Err(corrupt()),
            n => Ok(n),
        }
    })
}

fn put(c: &Connection, ns: [u8; 16], key: &[u8], v: &[u8]) -> Result<(), Fail> {
    c.prepare_cached(PUT)
        .and_then(|mut s| s.execute(params![ns.as_slice(), key, v]))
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
fn holds(c: &Connection, cond: &Cond<'_>) -> Result<bool, CandidateError> {
    let mut statement = candidate_statement(c, GET, &[&cond.namespace.as_slice(), &cond.key])?;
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

/// One opened dataset: its three facts and its connection.
pub(crate) struct Engine {
    dataset: [u8; 16],
    atomic_domain: [u8; 16],
    authority: [u8; 16],
    /// The most request bytes one entry accepts (`input_budget_bytes`; `usize::MAX` = host admission only).
    budget: usize,
    connection: Mutex<Connection>,
}

impl Engine {
    /// Opens (creating when empty) the native file the settings name and checks its durability posture. The 1.5.5
    /// data step has already run (`migrate::run`); a file that is not this build's schema is refused, nothing written.
    pub(crate) fn open(settings: &Settings, budget: usize, mint: Mint<'_>) -> Result<Self, Fail> {
        let unknown = |text: &'static str| Fail::refused_because(refused::R_VERSION, text);
        let path = schema::configured_path(Path::new(&settings.db_path)).map_err(|e| match e {
            schema::Error::Unsupported => Fail::refused_because(
                refused::R_CONFIG,
                "db_path names a SQLite location this store cannot open (read-only and non-file URIs are refused)",
            ),
            _ => Fail::failed(failed::F_UNAVAILABLE),
        })?;
        let name = path.to_str().ok_or_else(|| {
            Fail::refused_because(refused::R_CONFIG, "db_path is not valid UTF-8")
        })?;
        #[cfg(unix)]
        if name != ":memory:" {
            use std::os::unix::fs::OpenOptionsExt;
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => drop(file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(Fail::failed(failed::F_UNAVAILABLE)),
            }
        }
        let mut c = Connection::open(name).map_err(db)?;
        c.busy_timeout(std::time::Duration::from_millis(
            u64::try_from(settings.busy_timeout_ms).unwrap_or(0),
        ))
        .map_err(db)?;
        let tx = c
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db)?;
        let present: i64 = tx
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let ids = if present == 0 {
            if !schema::uninitialized(&tx).map_err(|_| Fail::failed(failed::F_UNAVAILABLE))? {
                return Err(unknown("UNKNOWN: this SQLite file holds no busbar store this build knows; nothing was written"));
            }
            let mut ids = [[0; 16]; 3];
            for id in &mut ids {
                *id = mint().map_err(|e| Fail::failed_because(failed::F_UNAVAILABLE, e))?;
            }
            tx.execute_batch(schema::DDL).map_err(db)?;
            for (key, v) in [
                ("dataset", ids[0].as_slice()),
                ("atomic_domain", ids[1].as_slice()),
                ("clock_authority", ids[2].as_slice()),
                ("physical_format", &PHYSICAL_VERSION.to_le_bytes()),
            ] {
                tx.execute("INSERT INTO meta VALUES(?1,?2)", params![key, v])
                    .map_err(db)?;
            }
            schema::install_empty_origin(&tx).map_err(|_| Fail::failed(failed::F_UNAVAILABLE))?;
            ids
        } else {
            if !schema::current_schema(&tx).map_err(|_| {
                unknown(
                    "UNKNOWN: not a canonical SQLite dataset of this build; nothing was written",
                )
            })? {
                return Err(unknown(
                    "UNKNOWN: not a canonical SQLite dataset of this build; nothing was written",
                ));
            }
            let mut ids = [[0; 16]; 3];
            for (i, k) in ["dataset", "atomic_domain", "clock_authority"]
                .iter()
                .enumerate()
            {
                let v: Vec<u8> = tx
                    .query_row("SELECT value FROM meta WHERE key=?1", [k], |r| r.get(0))
                    .map_err(|_| corrupt())?;
                ids[i] = v.try_into().map_err(|_| corrupt())?;
                if ids[i] == [0; 16] {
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
            connection: Mutex::new(c),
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
    pub(crate) fn connection(&self) -> MutexGuard<'_, Connection> {
        self.guard().expect("the connection")
    }

    fn guard(&self) -> Result<MutexGuard<'_, Connection>, Fail> {
        self.connection
            .lock()
            .map_err(|_| Fail::failed(failed::F_UNAVAILABLE))
    }

    fn admit(&self, request: &[u8]) -> Result<(), Fail> {
        if request.len() > self.budget {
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
        u64::try_from(now).map_err(|_| corrupt())
    }

    /// `clock`: the authoritative UTC for the dataset, as one CLOCK record.
    pub(crate) fn clock(&self, dataset: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.bind(
            dataset
                .try_into()
                .map_err(|_| invalid("a dataset is 16 bytes"))?,
        )?;
        let c = self.guard()?;
        out.put_pod(
            wire::tag::CLOCK,
            &wire::ClockRec {
                observed_at: Self::now(&c)?,
                authority: self.authority,
            },
        )?;
        Ok(())
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
    pub(crate) fn read(&self, req: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        let mut addresses: Vec<(wire::AddressRec, &[u8])> = Vec::new();
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag).into());
            }
            stage(&mut addresses, rec.pod_tail::<wire::AddressRec>()?)?;
        }
        self.bind(head.dataset)?;
        let mut c = self.guard()?;
        let tx = Tx::begin(&mut c, DEFERRED).map_err(db)?;
        let now = Self::now(&tx)?;
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        if !permits(&head.guard, now)? {
            out.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
            return Ok(());
        }
        out.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
        for (address, key) in &addresses {
            with_value(&tx, address.namespace, key, |value| {
                match value {
                    Some(value) => out.put_pod_tail(
                        wire::tag::VALUE,
                        &wire::ValueRec { found: 1, _r: 0 },
                        value,
                    )?,
                    None => out.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?,
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
    pub(crate) fn scan(&self, req: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
        } else {
            None
        };
        end(&mut recs)?;
        if head.flags
            & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
            != 0
        {
            return Err(RecErr::Size.into());
        }
        self.bind(head.dataset)?;
        let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
        let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
        let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let mut c = self.guard()?;
        let tx = Tx::begin(&mut c, DEFERRED).map_err(db)?;
        let g = generation(&tx, head.namespace)?;
        if !allow_change && pinned && head.generation != g {
            out.put_pod(
                wire::tag::SCAN_DONE,
                &wire::ScanDone {
                    code: wire::SCAN_STALE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation: g,
                },
            )?;
            return Ok(());
        }
        let (bound, statement) = match after {
            Some(after) if after >= prefix => (after, SCAN_AFTER),
            _ => (prefix, SCAN_FROM),
        };
        let mut stmt = tx.prepare_cached(statement).map_err(db)?;
        let mut cursor = stmt
            .query(params![head.namespace.as_slice(), bound])
            .map_err(db)?;
        let mut rows: Vec<(SecureVec, SecureVec)> = Vec::new();
        rows.try_reserve(max_rows.min(256)).map_err(|_| limit())?;
        let mut used = 0usize;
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
            // SQLite's substr() of a zero-length BLOB is NULL, so the former filter never matched the empty key,
            // even under the empty prefix. It sorts first; skip it.
            if key.is_empty() {
                continue;
            }
            let value = row
                .get_ref(1)
                .map_err(|_| corrupt())?
                .as_blob()
                .map_err(|_| corrupt())?;
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            if rows.len() == max_rows || size > max_bytes - used {
                more = true;
                break;
            }
            rows.try_reserve(1).map_err(|_| limit())?;
            let mut held_key = SecureVec::with_capacity(key.len()).map_err(|_| limit())?;
            held_key.extend(key).map_err(|_| limit())?;
            let mut held_value = SecureVec::with_capacity(value.len()).map_err(|_| limit())?;
            held_value.extend(value).map_err(|_| limit())?;
            rows.push((held_key, held_value));
            used += size;
        }
        if more && rows.is_empty() {
            return Err(invalid(
                "one row is larger than the scan's max_bytes, so no page can hold it",
            ));
        }
        out.put_pod(
            wire::tag::SCAN_DONE,
            &wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: if more {
                    wire::SCAN_CONTINUE
                } else {
                    wire::SCAN_EXHAUSTED
                },
                generation: g,
            },
        )?;
        let mut scratch = SecureVec::new();
        for (key, value) in &rows {
            slot::write_row(out, &mut scratch, key, value).map_err(|e| match e {
                slot::RowErr::Full(e) => Fail::from(e),
                slot::RowErr::Size | slot::RowErr::Allocation => limit(),
            })?;
        }
        if more {
            let last = rows.last().ok_or_else(corrupt)?;
            out.put(wire::tag::NEXT, &last.0)?;
        }
        Ok(())
    }

    /// `commit`: STORE-TRANSACTIONS §2.5 M1, one IMMEDIATE transaction. `fp` is the candidate's fingerprint (the
    /// digest of the request bytes); the store's UTC is SQLite's own.
    pub(crate) fn commit(
        &self,
        req: &[u8],
        fp: [u8; 32],
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.admit(req)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            slot::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            slot::PrepareErr::Allocation => limit(),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid("a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0"),
        })?;
        // Prepare namespace metadata before taking SQLite's database-wide writer lock. Only the
        // exclusive entries advance generations, after the earlier M1 verdict checks below.
        let plan = slot::try_prelude_order(
            c.head
                .fences
                .iter()
                .chain(&c.predicates)
                .map(|c| (&c.namespace, c.key, slot::Use::Condition))
                .chain(
                    c.mutations
                        .iter()
                        .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
                ),
        )
        .map_err(|_| limit())?;
        // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        let mut conn = self.guard()?;
        let tx = Tx::begin(&mut conn, IMMEDIATE).map_err(db)?;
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
                    out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_STALE))?;
                    return Ok(());
                }
                Judgement::OpIdConflict => {
                    out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_OPID_CONFLICT))?;
                    return Ok(());
                }
                Judgement::Replay => {
                    let row = row.ok_or_else(corrupt)?;
                    out.put_pod(wire::tag::COMMITTED, &row.replay(self.authority))?;
                    return Ok(());
                }
            }
        }
        // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
        for fence in &c.head.fences {
            let held = match holds(&tx, fence) {
                Ok(held) => held,
                Err(error) => {
                    return finish_candidate_error(
                        tx,
                        error,
                        answer(wire::COMMIT_CAPACITY_REFUSED),
                        out,
                    )
                }
            };
            if !held {
                out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_FENCED))?;
                return Ok(());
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
                let held = match holds(&tx, predicate) {
                    Ok(held) => held,
                    Err(error) => {
                        return finish_candidate_error(
                            tx,
                            error,
                            answer(wire::COMMIT_CAPACITY_REFUSED),
                            out,
                        )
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
                record(&tx, writer, index, seq, &fp, verdict, now)?;
                tx.commit().map_err(db)?;
            }
            out.put_pod(wire::tag::COMMITTED, &answer(verdict.code()))?;
            return Ok(());
        }
        // Step 5: every namespace's next generation, checked before any effect.
        let mut advances: Vec<([u8; 16], u64)> = Vec::new();
        for ns in plan
            .iter()
            .filter_map(|(ns, exclusive)| exclusive.then_some(*ns))
        {
            let next = generation(&tx, ns)?
                .checked_add(1)
                .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
            stage(&mut advances, (ns, next))?;
        }
        // Step 6: the slot record, then the effects, then the generations, all in this transaction.
        if let CommitSlot::Slotted { slot: index, .. } = c.head.slot {
            record(&tx, writer, index, seq, &fp, Verdict::Applied, now)?;
        }
        for m in &c.mutations {
            match apply(&tx, m) {
                Ok(()) => {}
                Err(error) => {
                    return finish_candidate_error(
                        tx,
                        error,
                        answer(wire::COMMIT_CAPACITY_REFUSED),
                        out,
                    )
                }
            }
        }
        for (ns, next) in advances {
            put(&tx, wire::GENERATION_NS, &ns, &next.to_le_bytes())?;
        }
        // A COMMIT error can be ambiguous. Never turn it into a false refusal: it is FAILED, and core reads back.
        tx.commit().map_err(db)?;
        out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_APPLIED))?;
        Ok(())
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

fn candidate_statement<'a>(
    c: &'a Connection,
    sql: &str,
    values: &[&dyn rusqlite::ToSql],
) -> Result<rusqlite::CachedStatement<'a>, CandidateError> {
    let mut statement = c.prepare_cached(sql).map_err(db)?;
    for (index, value) in values.iter().enumerate() {
        statement
            .raw_bind_parameter(index + 1, *value)
            .map_err(CandidateError::Native)?;
    }
    Ok(statement)
}

/// Called only before either COMMIT path. A failed explicit rollback stays failure even if Drop's
/// best-effort cleanup later succeeds. A lost capacity output likewise does not deliver a decision.
fn finish_candidate_error(
    tx: Tx<'_>,
    error: CandidateError,
    answer: wire::Committed,
    out: &mut impl Writer,
) -> Result<(), Fail> {
    match error {
        CandidateError::Native(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::TooBig) => {
            tx.rollback()?;
            out.put_pod(wire::tag::COMMITTED, &answer)?;
            Ok(())
        }
        CandidateError::Native(e) => Err(db(e)),
        CandidateError::Other(e) => Err(e),
    }
}

/// One mutation's effect against the transaction's own state (a `DeleteRange` selects its keys now).
fn apply(tx: &Connection, m: &Mut<'_>) -> Result<(), CandidateError> {
    match m.tag {
        wire::MUTATION_PUT => {
            let mut statement =
                candidate_statement(tx, PUT, &[&m.namespace.as_slice(), &m.key, &m.value])?;
            // The admitted records schema has no triggers or computed columns: this statement binds
            // the candidate namespace/key/value and builds precisely its replacement record.
            statement
                .raw_execute()
                .map(drop)
                .map_err(CandidateError::Native)
        }
        wire::MUTATION_DELETE => {
            candidate_statement(tx, DELETE, &[&m.namespace.as_slice(), &m.key])?
                .raw_execute()
                .map(drop)
                .map_err(|e| CandidateError::Other(db(e)))
        }
        // G1: the store's per-writer delete of every slot row. The decode guarantees a 16-byte writer prefix (G2).
        wire::MUTATION_DELETE_RANGE if m.namespace == wire::SLOT_NS => {
            let writer = <[u8; 16]>::try_from(m.key).map_err(|_| corrupt())?;
            tx.prepare_cached(SLOTS_CLOSE)
                .and_then(|mut s| s.execute([writer.as_slice()]))
                .map(drop)
                .map_err(|e| CandidateError::Other(db(e)))
        }
        wire::MUTATION_DELETE_RANGE => {
            // SQLite cannot hold a key with a byte length above i64::MAX, so none can match.
            match i64::try_from(m.exact_length) {
                Ok(length) => delete_range(tx, m.namespace, m.key, length).map(drop),
                Err(_) => Ok(()),
            }
        }
        // The decode admits only the three mutation tags.
        _ => Err(corrupt().into()),
    }
}
