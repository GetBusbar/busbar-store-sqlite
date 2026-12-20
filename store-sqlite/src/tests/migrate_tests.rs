// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 6 (P1), store-sqlite: the 1.5.5 data step (the settings bag rule is in `settings_tests.rs`).
//! Every 1.5.5 file here is a copy of a store the pinned v1.0.6 plugin wrote through its own write
//! path (`tests/fixtures/v6-release-1.0.6.db`, and the recorded 1.5.5 capture
//! `tests/fixtures/1.5.5/governance.db`, MANIFEST.tsv); a test edits a copy only to plant the
//! state it names.

use crate::cells::{self, table, Cell};
use crate::migrate::{run, Arm, Env, Hooks, STEPS};
use crate::schema::RECEIPT_ERA_REFUSAL;
use busbar_plugin_sdk::store::IMPORT_NS;
use rusqlite::{Connection, OpenFlags};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The v1.0.6 store with one recoverable SigV4 credential.
pub(crate) const RECOVERABLE: &str = "v6-release-1.0.6.db";
/// The recorded 1.5.5 capture: keys and usage, no credentials.
const NO_CREDENTIALS: &str = "1.5.5/governance.db";
const V155_TABLES: [&str; 8] = [
    "store_meta",
    "store_revision",
    "keys",
    "credentials",
    "denylist",
    "usage_windows",
    "usage_metering",
    "audit_log",
];

/// Own the whole directory so SQLite sidecars and sibling files go away with the database.
pub(crate) struct ScratchDb(PathBuf);

impl ScratchDb {
    pub(crate) fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sqlite-migrate-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir.join("governance.db"))
    }
}

impl std::ops::Deref for ScratchDb {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for ScratchDb {
    fn as_ref(&self) -> &Path {
        self
    }
}

impl Drop for ScratchDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

pub(crate) fn scratch(fixture: &str) -> ScratchDb {
    let path = ScratchDb::new();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture),
        &path,
    )
    .unwrap();
    path
}

pub(crate) fn quick() -> Hooks<'static> {
    Hooks {
        tries: 2,
        pause: Duration::from_millis(50),
        ..Hooks::for_open(200)
    }
}

/// The SUMMARY row: 2 versions, 3 counters for each tag 1..=LAST, `headless_cells`, `ignored` and the digest.
const SUMMARY_CELLS: usize = 2 + 3 * table::LAST as usize + 3;
/// The tags SUMMARY counts, 0 through LAST.
const TAGS: usize = table::LAST as usize + 1;

/// `run` with the host services a test has: identities that count up, and a deterministic stand-in for the host's
/// SHA-256 chain.
pub(crate) fn go(
    path: &str,
    gate: &mut dyn FnMut(u64) -> Result<(), String>,
    hooks: &Hooks<'_>,
) -> Result<Arm, String> {
    let mut n = 0u8;
    let mut mint = || {
        n += 1;
        Ok([n; 16])
    };
    let mut chain = |prev: &[u8; 32], key: &[u8], value: &[u8]| {
        let mut out = *prev;
        for (i, b) in key.iter().chain(value).enumerate() {
            out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*b);
        }
        Ok(out)
    };
    run(
        path,
        &mut Env {
            gate,
            mint: &mut mint,
            chain: &mut chain,
        },
        hooks,
    )
}

pub(crate) fn admit(n: u64) -> Result<(), String> {
    assert!(n > 0, "the gate is never asked about zero rows");
    Ok(())
}

pub(crate) fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Every object, journal mode, `user_version`, and every row of every table but `meta` (its dataset ids are
/// random per migration), each table's rows sorted.
fn dump(path: &Path) -> Vec<String> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut out = vec![format!(
        "user_version {}",
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    )];
    out.push(
        c.query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap(),
    );
    let objects: Vec<(String, String, Option<String>)> = c
        .prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (kind, name, sql) in objects {
        out.push(format!("{kind} {name} {sql:?}"));
        if kind != "table" || name == "meta" {
            continue;
        }
        let mut st = c.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let n = st.column_count();
        let mut rows: Vec<String> = st
            .query_map([], |r| {
                Ok((0..n)
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows.sort();
        out.extend(rows.into_iter().map(|row| format!("{name}: {row}")));
    }
    out
}

/// The rows of one table, sorted.
fn rows_of(c: &Connection, table: &str) -> Vec<String> {
    let mut st = c.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
    let n = st.column_count();
    let mut rows: Vec<String> = st
        .query_map([], |r| {
            Ok((0..n)
                .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                .collect::<Vec<_>>()
                .join("|"))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.sort();
    rows
}

/// The IMPORT rows, in key order.
pub(crate) fn import(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut st = c
        .prepare("SELECT key,value FROM records WHERE namespace=?1 ORDER BY key")
        .unwrap();
    let rows = st
        .query_map([IMPORT_NS.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows
}

fn int(cell: &Cell<'_>) -> i64 {
    match cell {
        Cell::Int(v) => *v,
        other => panic!("not an INT cell: {other:?}"),
    }
}

/// The SUMMARY row: per tag 1..=LAST `(source_rows, emitted)`, and the two physical versions.
fn summary(rows: &[(Vec<u8>, Vec<u8>)]) -> ([(i64, i64); TAGS], i64, i64) {
    let (_, value) = rows
        .iter()
        .find(|(key, _)| key.as_slice() == [table::SUMMARY])
        .expect("a SUMMARY row");
    let cells = cells::decode(value).unwrap();
    assert_eq!(cells.len(), SUMMARY_CELLS);
    let mut tags = [(0, 0); TAGS];
    for (tag, counts) in tags.iter_mut().enumerate().skip(1) {
        let at = 2 + 3 * (tag - 1);
        *counts = (int(&cells[at]), int(&cells[at + 1]));
        assert_eq!(int(&cells[at + 2]), 0, "consumed starts at 0");
    }
    assert!(matches!(cells[SUMMARY_CELLS - 1], Cell::Blob(d) if d.len() == 32));
    (tags, int(&cells[0]), int(&cells[1]))
}

fn count(c: &Connection, table: &str) -> i64 {
    c.query_row(&format!("SELECT count(*) FROM \"{table}\""), [], |r| {
        r.get(0)
    })
    .unwrap()
}

/// What busbar 1.5.5's own open runs (store-sqlite v1.0.6 `lib.rs:385-475`): one IMMEDIATE
/// transaction, its schema `IF NOT EXISTS`, then the revision seed.
fn open_as_155(path: &Path) -> rusqlite::Result<()> {
    let old = Connection::open(path)?;
    old.execute_batch("BEGIN IMMEDIATE")?;
    let ran = old
        .execute_batch(include_str!("../../tests/fixtures/released-1.0.6.sql"))
        .and_then(|()| {
            old.execute(
                "INSERT INTO store_revision(id,revision) VALUES(0,0) ON CONFLICT(id) DO NOTHING",
                [],
            )
        })
        .and_then(|_| old.execute_batch("COMMIT"));
    if ran.is_err() {
        old.execute_batch("ROLLBACK")?;
    }
    ran
}

// --- The data step reads no number of its own ---

#[test]
fn the_migrate_module_reads_no_number_of_its_own() {
    // §A5 "one reading of numbers": the bag arrives as the SDK's typed reading; migrate.rs never
    // parses a number or a JSON document itself.
    let source = include_str!("../migrate.rs");
    for banned in [
        "as_str().parse",
        ".parse::<",
        "from_str_radix",
        "serde_json::from_",
        "sonic_rs::from_",
    ] {
        assert!(!source.contains(banned), "migrate.rs contains `{banned}`");
    }
}

// --- The data step ---

#[test]
fn memory_absent_and_empty_files_take_no_data_step() {
    let mut never = |_: u64| -> Result<(), String> { panic!("no gate without 1.5.5 rows") };
    assert_eq!(go(":memory:", &mut never, &quick()), Ok(Arm::Ephemeral));
    let path = scratch(NO_CREDENTIALS);
    let absent = path.with_file_name("absent.db");
    assert_eq!(go(path_text(&absent), &mut never, &quick()), Ok(Arm::Fresh));
    assert!(!absent.exists(), "detect creates nothing");
    std::fs::write(&absent, b"").unwrap();
    assert_eq!(go(path_text(&absent), &mut never, &quick()), Ok(Arm::Fresh));
    assert_eq!(std::fs::read(&absent).unwrap(), b"");
}

/// Reds (19), (22), (34): every 1.5.5 row is in IMPORT as its R0 row, the 1.5.5 tables are kept
/// as `busbar155_*` (the rollback source), the stub fails 1.5.5's own open, and SUMMARY counts
/// what the store held.
#[test]
fn a_155_store_migrates_in_one_transaction_into_import_rows() {
    let path = scratch(RECOVERABLE);
    let original = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let before: Vec<(String, Vec<String>)> = V155_TABLES
        .iter()
        .map(|t| ((*t).to_owned(), rows_of(&original, t)))
        .collect();
    // Per tag, the 1.5.5 rows it counts: the core-kind tables one each, the legacy rows every other table but the
    // store's bookkeeping (`store_meta`).
    let counts: Vec<(u8, i64)> = [
        (table::CREDENTIAL, &["credentials"][..]),
        (table::REVISION, &["store_revision"]),
        (table::DENY, &["denylist"]),
        (table::AUDIT, &["audit_log"]),
        (table::ROW, &["keys", "usage_windows", "usage_metering"]),
    ]
    .iter()
    .map(|(tag, tables)| (*tag, tables.iter().map(|t| count(&original, t)).sum()))
    .collect();
    drop(original);
    let mut asked = Vec::new();
    let mut gate = |n: u64| -> Result<(), String> {
        asked.push(n);
        Ok(())
    };
    assert_eq!(go(path_text(&path), &mut gate, &quick()), Ok(Arm::Migrated));
    assert_eq!(asked, [1], "one recoverable credential, asked once");

    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    for (table, rows) in &before {
        assert_eq!(
            &rows_of(&c, &format!("busbar155_{table}")),
            rows,
            "`{table}` is kept byte for byte as busbar155_{table}"
        );
    }
    let format: Vec<u8> = c
        .query_row(
            "SELECT value FROM meta WHERE key='physical_format'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(format, 3u32.to_le_bytes());
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        c.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "delete",
        "the migration connection never enters WAL"
    );
    drop(c);

    let rows = import(&path);
    let (tags, from, to) = summary(&rows);
    assert_eq!((from, to), (6, 3));
    for (tag, held) in counts {
        let (source, emitted) = tags[usize::from(tag)];
        assert_eq!(source, held, "R0 table {tag} counts every 1.5.5 row");
        let written = rows
            .iter()
            .filter(|(key, _)| cells::tag_of(key) == Some(tag))
            .count();
        assert_eq!(emitted as usize, written, "R0 table {tag} emitted");
        assert_eq!(
            emitted, source,
            "one IMPORT row per 1.5.5 row of table {tag}"
        );
    }
    // Every `keys` row is a legacy row keyed by its table id and its primary key.
    let source = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut st = source
        .prepare("SELECT id FROM busbar155_keys ORDER BY id")
        .unwrap();
    let keys: Vec<String> = st
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!keys.is_empty());
    for id in keys {
        let key = cells::key(table::ROW, &[Cell::Text("keys"), Cell::Text(&id)]);
        let (_, value) = rows
            .iter()
            .find(|(k, _)| *k == key)
            .expect("a legacy `keys` row");
        let cells = cells::decode(value).unwrap();
        assert_eq!(cells[0], Cell::Text("keys"));
        assert!(cells.contains(&Cell::Text(&id)));
    }
    drop(st);
    drop(source);

    // (22) busbar 1.5.5 opening the migrated file fails at the stub and changes nothing.
    let migrated = dump(&path);
    assert!(open_as_155(&path).is_err());
    assert_eq!(dump(&path), migrated);
    // A second boot takes the current path.
    let mut never = |_: u64| -> Result<(), String> { panic!("a current store asks no gate") };
    assert_eq!(go(path_text(&path), &mut never, &quick()), Ok(Arm::Current));
    assert_eq!(dump(&path), migrated);
}

/// Red (rg2): keys and usage but no credential row: migrated, the gate never called.
#[test]
fn a_store_without_recoverable_rows_never_asks_the_gate() {
    let path = scratch(NO_CREDENTIALS);
    let mut never = |_: u64| -> Result<(), String> { panic!("zero recoverable rows ask nothing") };
    assert_eq!(
        go(path_text(&path), &mut never, &quick()),
        Ok(Arm::Migrated)
    );
    let rows = import(&path);
    let (tags, _, _) = summary(&rows);
    assert_eq!(tags[usize::from(table::CREDENTIAL)], (0, 0));
    // Legacy rows: one per 1.5.5 row of every legacy table, nothing grouped.
    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let held: i64 = ["keys", "usage_windows", "usage_metering"]
        .iter()
        .map(|t| count(&c, &format!("busbar155_{t}")))
        .sum();
    assert!(held > 0);
    assert_eq!(tags[usize::from(table::ROW)], (held, held));
}

/// Red (rg1): recoverable rows and a refusing gate: its text unchanged, the file byte-identical,
/// because the count runs on the detect connection before the journal-mode probe.
#[test]
fn a_refusing_gate_leaves_the_file_byte_identical() {
    let path = scratch(RECOVERABLE);
    let before = std::fs::read(&path).unwrap();
    let mut asked = 0;
    let mut gate = |n: u64| -> Result<(), String> {
        asked += 1;
        assert_eq!(n, 1);
        Err("CONFIG: add credentials.at_rest.key".to_owned())
    };
    assert_eq!(
        go(path_text(&path), &mut gate, &quick()),
        Err("CONFIG: add credentials.at_rest.key".to_owned())
    );
    assert_eq!(asked, 1);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // The pinned 1.5.5 still opens it.
    assert!(open_as_155(&path).is_ok());
}

/// Red (rg3): a recoverable row written after the detect count (n0 = 0), before BEGIN EXCLUSIVE,
/// is counted again under the lock; a refusal rolls back and every table is as it was.
#[test]
fn a_recoverable_row_added_after_detect_is_recounted_under_the_lock() {
    let path = scratch(NO_CREDENTIALS);
    let plant = |p: &Path| {
        let c = Connection::open(p).unwrap();
        let key: String = c
            .query_row("SELECT id FROM keys ORDER BY id LIMIT 1", [], |r| r.get(0))
            .unwrap();
        c.execute(
            "INSERT INTO credentials(id,key_id,kind,slot,public_id,secret,secret_form,created_at,updated_at,revision) \
             VALUES('cred-rg3',?1,'sigv4',0,'AKIDRG3','v1:plain:rg3-secret','recoverable',1,1,0)",
            [key],
        )
        .unwrap();
    };
    let planted = RefCell::new(None);
    let before_probe = |p: &Path| {
        plant(p);
        *planted.borrow_mut() = Some(dump(p));
    };
    let hooks = Hooks {
        before_probe: &before_probe,
        ..quick()
    };
    let mut asked = Vec::new();
    let mut gate = |n: u64| -> Result<(), String> {
        asked.push(n);
        Err("CONFIG: no at-rest key".to_owned())
    };
    assert_eq!(
        go(path_text(&path), &mut gate, &hooks),
        Err("CONFIG: no at-rest key".to_owned())
    );
    assert_eq!(asked, [1], "n0 = 0 asks nothing; n1 = 1 asks once");
    assert_eq!(Some(dump(&path)), planted.into_inner());
    assert!(open_as_155(&path).is_ok());
}

/// Red (33): a kill at each step boundary (an injected failure there; the migration connection
/// closes without COMMIT) leaves the 1.5.5 store as it was, and the next boot ends in the same
/// store as an uninterrupted run.
#[test]
fn a_kill_at_each_step_converges_on_the_uninterrupted_result() {
    let reference = scratch(RECOVERABLE);
    assert_eq!(
        go(path_text(&reference), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
    let uninterrupted = dump(&reference);
    let seen = RefCell::new(Vec::<String>::new());
    for stop in STEPS {
        let path = scratch(RECOVERABLE);
        let mode: String = Connection::open(&path)
            .unwrap()
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let original = dump(&path);
        let fail = |step: &str| {
            seen.borrow_mut().push(step.to_owned());
            step == stop
        };
        let hooks = Hooks {
            fail: &fail,
            ..quick()
        };
        let refusal = go(path_text(&path), &mut admit, &hooks).unwrap_err();
        assert!(refusal.starts_with("STORE"), "{stop}: {refusal}");
        assert_eq!(
            dump(&path),
            original,
            "nothing happened before COMMIT ({stop})"
        );
        assert!(open_as_155(&path).is_ok(), "1.5.5 still opens it ({stop})");
        assert_eq!(
            go(path_text(&path), &mut admit, &quick()),
            Ok(Arm::Migrated)
        );
        assert_eq!(
            dump(&path),
            uninterrupted,
            "converged after a kill at {stop}"
        );
    }
    let seen = seen.into_inner();
    for step in STEPS {
        assert!(
            seen.iter().any(|s| s == step),
            "step {step} is a boundary the run passes"
        );
    }
}

/// Reds (20), (21): nothing invented, nothing dropped.
#[test]
fn verify_refuses_an_altered_row_and_a_skipped_row() {
    let alter = |c: &Connection| {
        c.execute(
            "UPDATE records SET value = x'00' WHERE namespace=?1 AND key=(SELECT min(key) FROM records WHERE namespace=?1)",
            [IMPORT_NS.as_slice()],
        )
        .unwrap();
    };
    let skip_key = |tag: u8, index: u64| tag == table::CREDENTIAL && index == 0;
    let skip_usage = |tag: u8, index: u64| tag == table::ROW && index == 2;
    for hooks in [
        Hooks {
            after_convert: &alter,
            ..quick()
        },
        Hooks {
            skip: &skip_key,
            ..quick()
        },
        Hooks {
            skip: &skip_usage,
            ..quick()
        },
    ] {
        let path = scratch(RECOVERABLE);
        let original = dump(&path);
        let refusal = go(path_text(&path), &mut admit, &hooks).unwrap_err();
        assert!(refusal.starts_with("VERIFY"), "{refusal}");
        assert_eq!(dump(&path), original);
    }
}

#[test]
fn verification_checks_later_batches_and_the_partial_tail() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Arc;

    let path = scratch(RECOVERABLE);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<130)
             INSERT INTO denylist(sub) SELECT printf('batch-%03d',i) FROM n",
        )
        .unwrap();
    let original = dump(&path);
    let alter = |c: &Connection| {
        let key = cells::key(table::DENY, &[Cell::Text("batch-130")]);
        let value = cells::value(&[Cell::Text("batch-130"), Cell::Text("changed"), Cell::Int(0)]);
        assert_eq!(
            c.execute(
                "UPDATE records SET value=? WHERE namespace=? AND key=?",
                rusqlite::params![value, IMPORT_NS.as_slice(), key]
            )
            .unwrap(),
            1
        );
    };
    let hooks = Hooks {
        after_convert: &alter,
        ..quick()
    };
    let refusal = go(path_text(&path), &mut admit, &hooks).unwrap_err();
    assert!(refusal.starts_with("VERIFY:"), "{refusal}");
    assert_eq!(dump(&path), original);

    let queries = Arc::new(AtomicU64::new(0));
    let trace = |c: &mut Connection| {
        let queries = Arc::clone(&queries);
        let count = move |event: TraceEvent<'_>| {
            if matches!(event, TraceEvent::Stmt(_, sql) if sql.starts_with("WITH expected(")) {
                queries.fetch_add(1, Ordering::Relaxed);
            }
        };
        c.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(count))
            .unwrap();
    };
    let hooks = Hooks {
        on_conn: &trace,
        ..quick()
    };
    assert_eq!(go(path_text(&path), &mut admit, &hooks), Ok(Arm::Migrated));
    assert_eq!(queries.load(Ordering::Relaxed), 3);
}

/// Reds (3), (4), (5): the marker verdict, before any 1.5.5 name is read; nothing written.
#[test]
fn the_marker_verdict_refuses_newer_older_and_unparseable_markers() {
    for (marker, word) in [
        (4u32.to_le_bytes().to_vec(), "NEWER"),
        (1u32.to_le_bytes().to_vec(), "UNSUPPORTED"),
        (2u32.to_le_bytes().to_vec(), "UNSUPPORTED"),
        (vec![2], "UNKNOWN"),
    ] {
        let path = scratch(RECOVERABLE);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL,value BLOB NOT NULL) WITHOUT ROWID")
                .unwrap();
            c.execute(
                "INSERT INTO meta VALUES('physical_format',?1)",
                [marker.as_slice()],
            )
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let mut never = |_: u64| -> Result<(), String> { panic!("a marker verdict asks no gate") };
        let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
        assert!(refusal.starts_with(word), "{word}: {refusal}");
        if word == "UNSUPPORTED" {
            assert!(refusal.contains(RECEIPT_ERA_REFUSAL), "{refusal}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

/// Recognizable older stores get upgrade advice or a warning about 1.5.5's destructive drop.
#[test]
fn stores_older_than_155_are_refused_with_text_e_or_k() {
    for (version, ddl, text) in [
        (
            5,
            include_str!("../../tests/fixtures/released-1.0.6.sql"),
            "start 1.5.5 once on this file",
        ),
        (
            3,
            "CREATE TABLE keys(id TEXT); CREATE TABLE store_meta(k TEXT, v TEXT)",
            "would erase this data",
        ),
        (
            2,
            "CREATE TABLE virtual_keys(id TEXT); CREATE TABLE usage_ledger(bucket_id TEXT)",
            "would erase this data",
        ),
    ] {
        let path = ScratchDb::new();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!("{ddl}; PRAGMA user_version = {version};"))
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let mut never = |_: u64| -> Result<(), String> { panic!("no gate") };
        let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
        assert!(refusal.starts_with("UNSUPPORTED"), "v{version}: {refusal}");
        assert!(refusal.contains(text), "v{version}: {refusal}");
        assert!(refusal.contains(&format!("v{version}")), "{refusal}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

#[test]
fn a_foreign_user_version_does_not_identify_a_busbar_store() {
    for version in 1..=5 {
        for ddl in [
            "CREATE TABLE unrelated(id TEXT)",
            "CREATE TABLE keys(id TEXT)",
        ] {
            let path = ScratchDb::new();
            Connection::open(&path)
                .unwrap()
                .execute_batch(&format!("{ddl}; PRAGMA user_version = {version}"))
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            let refusal = go(path_text(&path), &mut admit, &quick()).unwrap_err();
            assert!(refusal.starts_with("UNKNOWN:"), "{refusal}");
            assert!(!refusal.contains("1.5.5"), "{refusal}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }
}

/// Red (32): the structure, not the text: a store whose tables were renamed away and back
/// (SQLite re-quotes the stored DDL) still migrates; one differing column is UNKNOWN naming it.
#[test]
fn the_structure_check_survives_renames_and_names_a_differing_table() {
    let path = scratch(RECOVERABLE);
    {
        let c = Connection::open(&path).unwrap();
        for t in V155_TABLES {
            c.execute_batch(&format!("ALTER TABLE {t} RENAME TO away_{t}"))
                .unwrap();
        }
        for t in V155_TABLES {
            c.execute_batch(&format!("ALTER TABLE away_{t} RENAME TO {t}"))
                .unwrap();
        }
    }
    assert_eq!(
        go(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );

    let path = scratch(RECOVERABLE);
    Connection::open(&path)
        .unwrap()
        .execute_batch("ALTER TABLE denylist ADD COLUMN extra TEXT")
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut never = |_: u64| -> Result<(), String> { panic!("no gate before the structure check") };
    let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
    assert!(refusal.starts_with("UNKNOWN"), "{refusal}");
    assert!(refusal.contains("`denylist`"), "{refusal}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// Red (10): a process holding the file in WAL (as every running 1.5.5 does, idle or not) fails
/// the journal-mode probe: LIVE_WRITER, the file byte-identical. Once it is gone, the same boot
/// migrates.
#[test]
fn a_live_writer_holding_the_file_in_wal_is_refused() {
    let path = scratch(RECOVERABLE);
    let live = Connection::open(&path).unwrap();
    assert_eq!(
        live.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    assert_eq!(count(&live, "keys"), 4);
    let before = std::fs::read(&path).unwrap();
    let attempts = std::cell::Cell::new(0);
    let hooks = Hooks {
        fail: &|step| {
            if step == "detect" {
                attempts.set(attempts.get() + 1);
            }
            false
        },
        ..Hooks::for_open(0)
    };
    assert_eq!(hooks.busy, Duration::ZERO);
    let refusal = go(path_text(&path), &mut admit, &hooks).unwrap_err();
    assert!(refusal.starts_with("LIVE_WRITER"), "{refusal}");
    assert_eq!(attempts.get(), 1, "zero timeout must not retry the probe");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        count(&live, "keys"),
        4,
        "the live writer still reads its store"
    );
    drop(live);
    let hooks = Hooks {
        on_conn: &|c| {
            let timeout: i64 = c
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(timeout, 731);
        },
        ..Hooks::for_open(731)
    };
    assert_eq!(go(path_text(&path), &mut admit, &hooks), Ok(Arm::Migrated));
}

/// Red (16): two 1.6.0 nodes booted together on one store: one migrates, the other waits on the
/// probe, re-detects and takes the current path.
#[test]
fn two_nodes_booted_together_migrate_once() {
    let path = scratch(RECOVERABLE);
    let hooks = || Hooks {
        tries: 20,
        pause: Duration::from_millis(100),
        ..Hooks::for_open(10_000)
    };
    let arms: Vec<Result<Arm, String>> = std::thread::scope(|s| {
        let (notify_a, wait_a) = std::sync::mpsc::channel();
        let (notify_b, wait_b) = std::sync::mpsc::channel();
        let worker = |notify: std::sync::mpsc::Sender<()>, wait: std::sync::mpsc::Receiver<()>| {
            let first = std::sync::atomic::AtomicBool::new(true);
            let before_probe = |_: &Path| {
                if first.swap(false, Ordering::Relaxed) {
                    notify.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(10)).unwrap();
                }
            };
            let hooks = Hooks {
                before_probe: &before_probe,
                ..hooks()
            };
            go(path_text(&path), &mut admit, &hooks)
        };
        let a = s.spawn(move || worker(notify_a, wait_b));
        let b = s.spawn(move || worker(notify_b, wait_a));
        vec![a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(
        arms.iter().filter(|a| **a == Ok(Arm::Migrated)).count(),
        1,
        "{arms:?}"
    );
    assert_eq!(
        arms.iter().filter(|a| **a == Ok(Arm::Current)).count(),
        1,
        "{arms:?}"
    );
    let rows = import(&path);
    let (tags, _, _) = summary(&rows);
    let (held, emitted) = tags[usize::from(table::ROW)];
    assert!(held > 0 && held == emitted, "{held} {emitted}");
}

#[test]
fn file_uri_migrates_the_canonical_decoded_legacy_file() {
    let original = scratch(RECOVERABLE);
    let path = original.with_file_name("legacy store.db");
    std::fs::rename(&original, &path).unwrap();
    let uri = format!(
        "file:{}?mode=rw&cache=private",
        path_text(&path).replace(' ', "%20")
    );
    assert_eq!(go(&uri, &mut admit, &quick()), Ok(Arm::Migrated));
    assert_eq!(go(path_text(&path), &mut admit, &quick()), Ok(Arm::Current));
    assert!(!import(&path).is_empty());
}

#[test]
fn unsupported_uri_cannot_migrate_a_legacy_file() {
    let path = scratch(RECOVERABLE);
    let before = std::fs::read(&path).unwrap();
    let uri = format!("file:{}?mode=ro", path_text(&path));
    assert!(go(&uri, &mut admit, &quick())
        .unwrap_err()
        .starts_with("CONFIG:"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// A foreign file with its own `meta` table (other columns) has no marker: it is refused UNKNOWN, never FAILED as a
/// data-step outage, and nothing is written.
#[test]
fn a_foreign_meta_table_without_the_marker_columns_is_unknown() {
    let path = ScratchDb::new();
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE meta(name TEXT, data TEXT); INSERT INTO meta VALUES('a','b');")
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut never = |_: u64| -> Result<(), String> { panic!("a foreign file asks no gate") };
    let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
    assert!(refusal.starts_with("UNKNOWN"), "{refusal}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
}

#[test]
fn sqlite_prefix_without_an_underscore_is_a_user_table() {
    let path = ScratchDb::new();
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE sqliteData(x)")
        .unwrap();
    let refusal = go(path_text(&path), &mut admit, &quick()).unwrap_err();
    assert!(refusal.starts_with("UNKNOWN:"), "{refusal}");
}

#[test]
fn an_empty_catalog_sqlite_file_with_nonzero_application_id_is_refused() {
    let path = ScratchDb::new();
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA application_id = 12345; CREATE TABLE tmp(x); DROP TABLE tmp;")
            .unwrap();
    }
    assert!(std::fs::metadata(&path).unwrap().len() > 0);
    let before = std::fs::read(&path).unwrap();
    let mut never = |_: u64| -> Result<(), String> { panic!("an unknown file asks no gate") };
    let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
    assert!(refusal.starts_with("UNKNOWN"), "{refusal}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
}

#[test]
fn a_hot_rollback_journal_is_recovered_during_migration() {
    let src = scratch(RECOVERABLE);
    let src_journal = PathBuf::from(format!("{}-journal", src.display()));
    let conn = Connection::open(&src).unwrap();
    assert_eq!(
        conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    let revision = |c: &Connection| {
        c.query_row(
            "SELECT revision FROM store_revision WHERE id = 0",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    let committed = revision(&conn);
    assert_ne!(committed, 999);
    conn.execute_batch("PRAGMA synchronous = FULL; BEGIN EXCLUSIVE; UPDATE store_revision SET revision = 999 WHERE id = 0;")
        .unwrap();
    // Spill the dirty page before copying. A journal alone can still have a zero header
    // while the uncommitted revision lives only in SQLite's page cache.
    conn.cache_flush().unwrap();
    let journal = std::fs::read(&src_journal).unwrap();
    assert!(journal.len() > 512);
    assert_eq!(
        &journal[..8],
        &[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]
    );

    let dst = ScratchDb::new();
    let dst_journal = PathBuf::from(format!("{}-journal", dst.display()));
    std::fs::copy(&src, &dst).unwrap();
    assert_eq!(revision(&Connection::open(&dst).unwrap()), 999);
    std::fs::write(&dst_journal, journal).unwrap();
    drop(conn);

    let recovered = std::cell::Cell::new(false);
    let hooks = Hooks {
        on_recovery: &|| recovered.set(true),
        ..quick()
    };
    assert_eq!(go(path_text(&dst), &mut admit, &hooks), Ok(Arm::Migrated));
    assert!(
        recovered.get(),
        "inspection must encounter SQLITE_READONLY_ROLLBACK"
    );
    let key = cells::key(table::REVISION, &[Cell::Int(0)]);
    let rows = import(&dst);
    let (_, value) = rows.iter().find(|(k, _)| *k == key).expect("revision");
    assert_eq!(cells::decode(value).unwrap(), [Cell::Int(committed)]);
}

#[test]
fn an_oversized_denylist_row_that_cannot_fit_a_scan_page_with_continuation_is_refused_and_rolled_back(
) {
    use busbar_plugin_sdk::typed::store::{self as wire, room};

    let path = scratch(NO_CREDENTIALS);
    let sub = "oversized-denylist-sub";
    let key_len = cells::key(table::DENY, &[Cell::Text(sub)]).len();
    let base_val_len = cells::value(&[Cell::Text(sub), Cell::Text(""), Cell::Int(1)]).len();
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let next = room(key_len);
    let target_val =
        crate::engine::OUT_MAX - done - 8 - std::mem::size_of::<wire::RowRec>() - key_len;
    let reason_len = ((target_val - base_val_len) / 8) * 8;
    let reason = "x".repeat(reason_len);
    let actual_val_len = cells::value(&[Cell::Text(sub), Cell::Text(&reason), Cell::Int(1)]).len();
    let row = room(std::mem::size_of::<wire::RowRec>() + key_len + actual_val_len);
    assert!(
        done + row <= crate::engine::OUT_MAX && done + row + next > crate::engine::OUT_MAX,
        "row fits only without continuation (done={done}, row={row}, next={next})"
    );

    {
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO denylist (sub, reason, created_at) VALUES (?1, ?2, 1)",
            rusqlite::params![sub, reason],
        )
        .unwrap();
    }
    let before = dump(&path);
    let mut never = |_: u64| -> Result<(), String> { panic!("no recoverable credentials") };
    let refusal = go(path_text(&path), &mut never, &quick()).unwrap_err();
    assert!(refusal.starts_with("UNKNOWN:"), "{refusal}");
    assert_eq!(
        dump(&path),
        before,
        "oversized migration row must roll back cleanly without publishing a native marker"
    );
}

/// Issue #15: a SQLite error during migration `COMMIT` can leave the on-disk outcome ambiguous,
/// so the diagnostic must report an unknown outcome rather than promising "nothing was written".
#[test]
fn migration_commit_error_reports_unknown_outcome_not_nothing_written() {
    use busbar_plugin_sdk::fail::failed;
    use busbar_plugin_sdk::types::Status;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    let path = scratch(RECOVERABLE);
    let original = dump(&path);
    let commits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&commits);
    let on_conn = move |conn: &mut Connection| {
        let seen = Arc::clone(&seen);
        // Veto only the migration COMMIT. Restoring WAL can commit a header change.
        conn.commit_hook(Some(move || seen.fetch_add(1, Ordering::SeqCst) == 0))
            .unwrap();
    };
    let hooks = Hooks {
        on_conn: &on_conn,
        ..quick()
    };

    let err = go(path_text(&path), &mut admit, &hooks).unwrap_err();
    assert_eq!(dump(&path), original, "the veto rolled back the migration");
    assert!(
        commits.load(Ordering::SeqCst) >= 1,
        "the migration COMMIT actually ran and failed"
    );
    assert!(err.starts_with("STORE:"), "{err}");
    assert!(err.contains("outcome is unknown"), "{err}");
    assert!(!err.contains("nothing was written"), "{err}");
    assert!(!err.contains("left as it was"), "{err}");

    let fail = crate::door::fail_of(err);
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

#[test]
fn migration_commit_busy_error_never_maps_to_live_writer_or_nothing_written() {
    let err = crate::migrate::commit_error(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        None,
    ));
    assert!(err.starts_with("STORE:"), "{err}");
    assert!(!err.starts_with("LIVE_WRITER"), "{err}");
    assert!(err.contains("outcome is unknown"), "{err}");
    assert!(!err.contains("nothing was written"), "{err}");
}
