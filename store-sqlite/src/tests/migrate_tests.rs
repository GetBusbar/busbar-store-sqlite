// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 6 (P1), store-sqlite: the settings bag rule and the 1.5.5 data step.
//! Every 1.5.5 file here is a copy of a store the pinned v1.0.6 plugin wrote through its own write
//! path (`tests/fixtures/v6-release-1.0.6.db`, and the recorded 1.5.5 capture
//! `tests/fixtures/1.5.5/governance.db`, MANIFEST.tsv); a test edits a copy only to plant the
//! state it names.

use crate::migrate::{run, Arm, Hooks, Migration, STEPS};
use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};
use busbar_contract::abi::sdk::store::cells::{self, table, Cell, IMPORT_NS};
use rusqlite::{Connection, OpenFlags};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The v1.0.6 store with one recoverable SigV4 credential.
const RECOVERABLE: &str = "v6-release-1.0.6.db";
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

fn scratch(fixture: &str) -> PathBuf {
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
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("governance.db");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture),
        &path,
    )
    .unwrap();
    path
}

fn quick() -> Hooks<'static> {
    Hooks {
        busy: Duration::from_millis(200),
        tries: 2,
        pause: Duration::from_millis(50),
        ..Hooks::NONE
    }
}

fn admit(n: u64) -> Result<(), String> {
    assert!(n > 0, "the gate is never asked about zero rows");
    Ok(())
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Every object, `user_version`, and every row of every table but `meta` (its dataset ids are
/// random per migration), each table's rows sorted.
fn dump(path: &Path) -> Vec<String> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut out = vec![format!(
        "user_version {}",
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    )];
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
fn import(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.prepare("SELECT key,value FROM records WHERE namespace=?1 ORDER BY key")
        .unwrap()
        .query_map([IMPORT_NS.0.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn int(cell: &Cell<'_>) -> i64 {
    match cell {
        Cell::Int(v) => *v,
        other => panic!("not an INT cell: {other:?}"),
    }
}

/// The SUMMARY row: per tag 1-7 `(source_rows, emitted)`, and the two physical versions.
fn summary(rows: &[(Vec<u8>, Vec<u8>)]) -> ([(i64, i64); 8], i64, i64) {
    let (_, value) = rows
        .iter()
        .find(|(key, _)| key.as_slice() == [table::SUMMARY])
        .expect("a SUMMARY row");
    let cells = cells::decode(value).unwrap();
    assert_eq!(cells.len(), cells::SUMMARY_CELLS);
    let mut tags = [(0, 0); 8];
    for (tag, counts) in tags.iter_mut().enumerate().skip(1) {
        let at = 2 + 3 * (tag - 1);
        *counts = (int(&cells[at]), int(&cells[at + 1]));
        assert_eq!(int(&cells[at + 2]), 0, "consumed starts at 0");
    }
    assert!(matches!(cells[cells::SUMMARY_CELLS - 1], Cell::Blob(d) if d.len() == 32));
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

// --- Settings: the bag rule (§A5 settings; red (1), and the C2 (v) corpus as P1's red) ---

#[test]
fn settings_keep_what_155_used_and_drop_every_other_key_with_one_line_each() {
    let bag = serde_json::json!({
        "db_path": {"env": "SQLITE_DB_SENTINEL"},
        "busy_timeout_ms": 731,
        "license_key": {"env": "SQLITE_LICENSE_SENTINEL"},
        "input_budget_bytes": 4096,
        "future": [1, {"nested": true}],
    });
    let answer = Migration::migrate(bag, "1.5.5");
    let expected =
        serde_json::json!({"db_path": {"env": "SQLITE_DB_SENTINEL"}, "busy_timeout_ms": 731});
    assert_eq!(
        answer,
        Migrated::new(expected.clone(), answer.report.clone(), Vec::new())
    );
    assert_eq!(answer.report.len(), 3, "{:?}", answer.report);
    for key in ["license_key", "input_budget_bytes", "future"] {
        assert_eq!(
            answer.report.iter().filter(|l| l.contains(key)).count(),
            1,
            "one line names `{key}`: {:?}",
            answer.report
        );
    }
    assert!(answer.report.iter().all(|l| !l.contains("SENTINEL")));
    assert!(answer.needs.is_empty());
    // A converted bag converts to itself, with nothing to report.
    assert_eq!(
        Migration::migrate(expected.clone(), "1.5.5"),
        Migrated::unchanged(expected)
    );
    // A current bag is echoed as it is, keys 1.5.5 never had included.
    let current = serde_json::json!({"db_path": "x.db", "input_budget_bytes": 4096});
    assert_eq!(
        Migration::migrate(current.clone(), "1.6.0"),
        Migrated::unchanged(current)
    );
}

#[test]
fn busy_timeout_follows_the_typed_reading_and_clamps_at_i32_max() {
    // C2 (v)'s corpus as `busy_timeout_ms`: kept exactly when the typed reading is a u64 (v1.0.6
    // `lib.rs:35-72`: an integer >= 0, any size), clamped to i32::MAX with one report line;
    // anything else is dropped with one report line (1.5.5 used its default).
    for (token, kept) in [
        ("5000", Some("5000")),
        ("0", Some("0")),
        ("-1", None),
        ("-0", None),
        ("5000.0", None),
        ("5e3", None),
        ("\"5000\"", None),
        ("null", None),
        ("18446744073709551615", Some("2147483647")),
        ("18446744073709551616", None),
        ("1e400", None),
    ] {
        let bytes = format!(r#"{{"db_path":"x.db","busy_timeout_ms":{token}}}"#);
        let Ok(reading) = busbar_contract::abi::sdk::life::settings_value(bytes.as_bytes()) else {
            // No typed reading: the boot refuses the bag before any plugin sees it.
            assert_eq!(token, "1e400");
            continue;
        };
        let answer = Migration::migrate(reading, "1.5.5");
        let expected = match kept {
            Some(n) => format!(r#"{{"db_path":"x.db","busy_timeout_ms":{n}}}"#),
            None => r#"{"db_path":"x.db"}"#.to_owned(),
        };
        let expected =
            busbar_contract::abi::sdk::life::settings_value(expected.as_bytes()).unwrap();
        assert_eq!(
            answer,
            Migrated::new(expected, answer.report.clone(), Vec::new()),
            "busy_timeout_ms = {token}"
        );
        let lines = usize::from(kept.is_none_or(|n| n == "2147483647"));
        assert_eq!(answer.report.len(), lines, "{token}: {:?}", answer.report);
        assert!(answer.report.iter().all(|l| l.contains("busy_timeout_ms")));
    }
}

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
    assert_eq!(run(":memory:", &mut never, &quick()), Ok(Arm::Ephemeral));
    let path = scratch(NO_CREDENTIALS);
    let absent = path.with_file_name("absent.db");
    assert_eq!(
        run(path_text(&absent), &mut never, &quick()),
        Ok(Arm::Fresh)
    );
    assert!(!absent.exists(), "detect creates nothing");
    std::fs::write(&absent, b"").unwrap();
    assert_eq!(
        run(path_text(&absent), &mut never, &quick()),
        Ok(Arm::Fresh)
    );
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
    let counts: Vec<i64> = [
        "keys",
        "credentials",
        "store_revision",
        "denylist",
        "usage_windows",
        "usage_metering",
        "audit_log",
    ]
    .iter()
    .map(|t| count(&original, t))
    .collect();
    drop(original);
    let mut asked = Vec::new();
    let mut gate = |n: u64| -> Result<(), String> {
        asked.push(n);
        Ok(())
    };
    assert_eq!(
        run(path_text(&path), &mut gate, &quick()),
        Ok(Arm::Migrated)
    );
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
    assert_eq!(format, 2u32.to_le_bytes());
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
    assert_eq!((from, to), (6, 2));
    for (i, tag) in [
        table::KEY,
        table::CREDENTIAL,
        table::REVISION,
        table::DENY,
        table::USAGE,
        table::METERING,
        table::AUDIT,
    ]
    .into_iter()
    .enumerate()
    {
        let (source, emitted) = tags[usize::from(tag)];
        assert_eq!(source, counts[i], "R0 table {tag} counts every 1.5.5 row");
        let written = rows
            .iter()
            .filter(|(key, _)| cells::tag_of(key) == Some(tag))
            .count();
        assert_eq!(emitted as usize, written, "R0 table {tag} emitted");
        if tag != table::USAGE {
            assert_eq!(
                emitted, source,
                "one IMPORT row per 1.5.5 row of table {tag}"
            );
        }
    }
    // The KEY rows are v1.0.6's `keys` cells in its column order.
    let source = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut st = source
        .prepare("SELECT id,name,generation_hash,revision FROM busbar155_keys ORDER BY id")
        .unwrap();
    let keys: Vec<(String, String, String, i64)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (id, name, generation, revision) in keys {
        let key = cells::key(table::KEY, &[Cell::Text(&id)]);
        let (_, value) = rows.iter().find(|(k, _)| *k == key).expect("a KEY row");
        let cells = cells::decode(value).unwrap();
        assert_eq!(cells.len(), 12);
        assert_eq!(cells[0], Cell::Text(&id));
        assert_eq!(cells[1], Cell::Text(&name));
        assert_eq!(cells[6], Cell::Text(&generation));
        assert_eq!(cells[11], Cell::Int(revision));
    }
    drop(st);
    drop(source);

    // (22) busbar 1.5.5 opening the migrated file fails at the stub and changes nothing.
    let migrated = dump(&path);
    assert!(open_as_155(&path).is_err());
    assert_eq!(dump(&path), migrated);
    // A second boot takes the current path.
    let mut never = |_: u64| -> Result<(), String> { panic!("a current store asks no gate") };
    assert_eq!(
        run(path_text(&path), &mut never, &quick()),
        Ok(Arm::Current)
    );
    assert_eq!(dump(&path), migrated);
}

/// Red (rg2): keys and usage but no credential row: migrated, the gate never called.
#[test]
fn a_store_without_recoverable_rows_never_asks_the_gate() {
    let path = scratch(NO_CREDENTIALS);
    let mut never = |_: u64| -> Result<(), String> { panic!("zero recoverable rows ask nothing") };
    assert_eq!(
        run(path_text(&path), &mut never, &quick()),
        Ok(Arm::Migrated)
    );
    let rows = import(&path);
    let (tags, _, _) = summary(&rows);
    assert_eq!(tags[usize::from(table::CREDENTIAL)], (0, 0));
    // USAGE: one cell per (bucket, window); its head and model rows all fold into it.
    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let cells_expected: i64 = c
        .query_row(
            "SELECT count(*) FROM (SELECT DISTINCT window_start,bucket_id FROM busbar155_usage_windows)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        tags[usize::from(table::USAGE)],
        (count(&c, "busbar155_usage_windows"), cells_expected)
    );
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
        run(path_text(&path), &mut gate, &quick()),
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
        run(path_text(&path), &mut gate, &hooks),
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
        run(path_text(&reference), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
    let uninterrupted = dump(&reference);
    let seen = RefCell::new(Vec::<String>::new());
    for stop in STEPS {
        let path = scratch(RECOVERABLE);
        let original = dump(&path);
        let fail = |step: &str| {
            seen.borrow_mut().push(step.to_owned());
            step == stop
        };
        let hooks = Hooks {
            fail: &fail,
            ..quick()
        };
        let refusal = run(path_text(&path), &mut admit, &hooks).unwrap_err();
        assert!(refusal.starts_with("STORE"), "{stop}: {refusal}");
        assert_eq!(
            dump(&path),
            original,
            "nothing happened before COMMIT ({stop})"
        );
        assert!(open_as_155(&path).is_ok(), "1.5.5 still opens it ({stop})");
        assert_eq!(
            run(path_text(&path), &mut admit, &quick()),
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
            [IMPORT_NS.0.as_slice()],
        )
        .unwrap();
    };
    let skip_key = |tag: u8, index: u64| tag == table::KEY && index == 1;
    let skip_usage = |tag: u8, index: u64| tag == table::USAGE && index == 2;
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
        let refusal = run(path_text(&path), &mut admit, &hooks).unwrap_err();
        assert!(refusal.starts_with("VERIFY"), "{refusal}");
        assert_eq!(dump(&path), original);
    }
}

/// Reds (3), (4), (5): the marker verdict, before any 1.5.5 name is read; nothing written.
#[test]
fn the_marker_verdict_refuses_newer_older_and_unparseable_markers() {
    for (marker, word) in [
        (3u32.to_le_bytes().to_vec(), "NEWER"),
        (1u32.to_le_bytes().to_vec(), "UNSUPPORTED"),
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
        let refusal = run(path_text(&path), &mut never, &quick()).unwrap_err();
        assert!(refusal.starts_with(word), "{word}: {refusal}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

/// Red (6): older than 1.5.5 is refused by 1.5.5's own drop predicate; nothing written.
#[test]
fn stores_older_than_155_are_refused_with_text_e_or_k() {
    for (version, ddl, text) in [
        (
            5,
            "CREATE TABLE keys(id TEXT)",
            "start 1.5.5 once on this file",
        ),
        (3, "CREATE TABLE keys(id TEXT)", "would erase this data"),
        (
            2,
            "CREATE TABLE virtual_keys(id TEXT)",
            "would erase this data",
        ),
        (
            4,
            "CREATE TABLE unrelated(id TEXT)",
            "start 1.5.5 once on this file",
        ),
    ] {
        let path = scratch(NO_CREDENTIALS);
        std::fs::remove_file(&path).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!("{ddl}; PRAGMA user_version = {version};"))
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let mut never = |_: u64| -> Result<(), String> { panic!("no gate") };
        let refusal = run(path_text(&path), &mut never, &quick()).unwrap_err();
        assert!(refusal.starts_with("UNSUPPORTED"), "v{version}: {refusal}");
        assert!(refusal.contains(text), "v{version}: {refusal}");
        assert!(refusal.contains(&format!("v{version}")), "{refusal}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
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
        run(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );

    let path = scratch(RECOVERABLE);
    Connection::open(&path)
        .unwrap()
        .execute_batch("ALTER TABLE denylist ADD COLUMN extra TEXT")
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut never = |_: u64| -> Result<(), String> { panic!("no gate before the structure check") };
    let refusal = run(path_text(&path), &mut never, &quick()).unwrap_err();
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
    let refusal = run(path_text(&path), &mut admit, &quick()).unwrap_err();
    assert!(refusal.starts_with("LIVE_WRITER"), "{refusal}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        count(&live, "keys"),
        4,
        "the live writer still reads its store"
    );
    drop(live);
    assert_eq!(
        run(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
}

/// Red (16): two 1.6.0 nodes booted together on one store: one migrates, the other waits on the
/// probe, re-detects and takes the current path.
#[test]
fn two_nodes_booted_together_migrate_once() {
    let path = scratch(RECOVERABLE);
    let hooks = || Hooks {
        busy: Duration::from_secs(10),
        tries: 20,
        pause: Duration::from_millis(100),
        ..Hooks::NONE
    };
    let arms: Vec<Result<Arm, String>> = std::thread::scope(|s| {
        let a = s.spawn(|| run(path_text(&path), &mut admit, &hooks()));
        let b = s.spawn(|| run(path_text(&path), &mut admit, &hooks()));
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
    assert_eq!(tags[usize::from(table::KEY)], (4, 4));
}
