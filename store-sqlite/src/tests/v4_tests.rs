// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
const NS: [u8; 16] = [9; 16];
const WRITER: [u8; 16] = [2; 16];
fn address(key: &[u8]) -> Address {
    Address {
        namespace: NS,
        key: key.to_vec(),
    }
}
pub(super) fn put(key: &[u8], value: &[u8]) -> Mutation<Own> {
    Mutation::Put {
        address: address(key),
        value: Secret::held(value.to_vec()),
    }
}
fn opened(
    settings: &[u8],
    secrets: &[&[u8]],
    host: Option<Host<busbar_contract::plugin::markers::StoreKind>>,
) -> Result<SqliteV4, String> {
    let store = SqliteV4::open(settings, secrets, host)?;
    store.connect_now()?;
    Ok(store)
}
fn store() -> SqliteV4 {
    opened(br#"{"db_path":":memory:"}"#, &[], None).unwrap()
}
pub(super) fn candidate(s: &SqliteV4, op: u128, mutations: Vec<Mutation<Own>>) -> Candidate<Own> {
    Candidate {
        id: AttemptId {
            dataset: s.facts().dataset,
            writer_epoch: 1,
            writer: WRITER,
            execution_epoch: 1,
            operation: op.to_le_bytes(),
        },
        codec: CANDIDATE_VERSION,
        predicates: vec![],
        mutations,
        time: None,
        result: Secret::held(b"result".to_vec()),
    }
}
pub(super) fn prepared(c: Candidate<Own>) -> PreparedCandidate<Own> {
    PreparedCandidate::new(c).unwrap()
}
fn initialization(s: &SqliteV4) -> Candidate<Own> {
    let root = Address {
        namespace: control::NAMESPACE.0,
        key: control::DATASET_KEY.to_vec(),
    };
    let writer = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    Candidate {
        id: AttemptId {
            dataset: s.facts().dataset,
            writer_epoch: 1,
            writer: WRITER,
            execution_epoch: 1,
            operation: 1u128.to_le_bytes(),
        },
        codec: CANDIDATE_VERSION,
        predicates: vec![
            Predicate {
                address: root.clone(),
                expected: ExpectedValue::Absent,
            },
            Predicate {
                address: writer.clone(),
                expected: ExpectedValue::Absent,
            },
        ],
        mutations: vec![
            Mutation::Put {
                address: root,
                value: Secret::held(
                    control::Dataset {
                        id: s.facts().dataset,
                        writer_epoch: 1,
                    }
                    .encode()
                    .unwrap()
                    .to_vec(),
                ),
            },
            Mutation::Put {
                address: writer,
                value: Secret::held(
                    control::Writer {
                        retired_through: 0,
                        admitted_through: 1,
                    }
                    .encode()
                    .unwrap()
                    .to_vec(),
                ),
            },
        ],
        time: None,
        result: Secret::held(vec![]),
    }
}
pub(super) fn bootstrap(s: &SqliteV4) {
    assert!(matches!(
        s.commit_test(&prepared(initialization(s)))
            .unwrap()
            .decision,
        Decision::Applied(_)
    ));
}
fn read_key(s: &SqliteV4, key: &[u8]) -> Option<Vec<u8>> {
    match s
        .read_now(&Read {
            dataset: s.facts().dataset,
            addresses: vec![address(key)],
            time: None,
        })
        .unwrap()
    {
        ReadResult::Values { values, .. } => {
            values[0].as_ref().map(|v| v.expose_own(&s.owner).clone())
        }
        _ => panic!(),
    }
}
fn scan(s: &SqliteV4) -> Scan {
    Scan {
        dataset: s.facts().dataset,
        namespace: NamespaceId(NS),
        prefix: vec![],
        after: None,
        generation: None,
        allow_change: false,
        max_items: 2,
        max_bytes: 1024 * 1024,
    }
}

fn file_settings() -> (std::path::PathBuf, Vec<u8>) {
    let dir = std::env::temp_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!(
        "sqlite-target-test-{:032x}.db",
        u128::from_le_bytes(random().unwrap())
    ));
    let settings = serde_json::to_vec(&serde_json::json!({"db_path":path})).unwrap();
    (path, settings)
}
fn close_file(path: &std::path::Path) {
    std::fs::remove_file(path).unwrap();
}
fn applied(s: &SqliteV4, c: Candidate<Own>) {
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::Applied(_)
    ))
}
#[test]
fn restart_preserves_identity_and_slot_row_replay() {
    let (path, cfg) = file_settings();
    let s = opened(&cfg, &[], None).unwrap();
    let info = s.facts();
    assert_eq!(info.durability, Durability::Local);
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"key", b"secret")]));
    let first = s.commit_test(&p).unwrap();
    drop(s);
    let s = opened(&cfg, &[], None).unwrap();
    assert_eq!(s.facts(), info);
    assert_eq!(read_key(&s, b"key"), Some(b"secret".to_vec()));
    let again = s.commit_test(&p).unwrap();
    assert_eq!(again.observed_at, first.observed_at);
    let Decision::Applied(v) = again.decision else {
        panic!()
    };
    // Results are never echoed: the host attempt rebuilds its own.
    assert!(v.expose_own(&s.owner).is_empty());
    let conflict = prepared(candidate(&s, 2, vec![put(b"key", b"other")]));
    assert!(matches!(
        s.commit_test(&conflict).unwrap().decision,
        Decision::OpIdConflict
    ));
    drop(s);
    close_file(&path);
}
#[test]
fn uninitialized_and_nonempty_missing_root_never_grant_authority() {
    let s = store();
    assert!(matches!(
        s.commit_test(&prepared(candidate(&s, 2, vec![put(b"a", b"b")])))
            .unwrap()
            .decision,
        Decision::Fenced
    ));
    {
        let c = s.guard().unwrap();
        super::put(&c, NS, b"preexisting", b"x").unwrap();
    }
    assert!(matches!(
        s.commit_test(&prepared(initialization(&s)))
            .unwrap()
            .decision,
        Decision::Fenced
    ));
    assert_eq!(read_key(&s, b"preexisting"), Some(b"x".to_vec()));
}
#[test]
fn exact_predicates_and_generations_prevent_races() {
    let (path, cfg) = file_settings();
    let a = opened(&cfg, &[], None).unwrap();
    bootstrap(&a);
    let b = opened(&cfg, &[], None).unwrap();
    let mut ca = candidate(&a, 2, vec![put(b"k", b"first")]);
    ca.predicates.push(Predicate {
        address: address(b"k"),
        expected: ExpectedValue::Absent,
    });
    let mut cb = candidate(&b, 3, vec![put(b"k", b"second")]);
    cb.predicates.push(Predicate {
        address: address(b"k"),
        expected: ExpectedValue::Absent,
    });
    let pa = prepared(ca);
    let pb = prepared(cb);
    std::thread::scope(|scope| {
        let one = scope.spawn(|| a.commit_test(&pa).unwrap());
        let two = scope.spawn(|| b.commit_test(&pb).unwrap());
        let decisions = [one.join().unwrap().decision, two.join().unwrap().decision];
        assert_eq!(
            decisions
                .iter()
                .filter(|d| matches!(d, Decision::Applied(_)))
                .count(),
            1
        );
        assert_eq!(
            decisions
                .iter()
                .filter(|d| matches!(d, Decision::ConditionConflict))
                .count(),
            1
        );
    });
    applied(&a, candidate(&a, 4, vec![put(b"z", b"z")]));
    let mut r = scan(&a);
    r.max_items = 1;
    let page = a.scan_now(&r).unwrap();
    assert!(page.next.is_some());
    r.after = page.next;
    r.generation = Some(page.generation);
    applied(&b, candidate(&b, 5, vec![put(b"new", b"new")]));
    assert_eq!(a.scan_now(&r).unwrap_err(), Failure::StaleScan);
    drop(a);
    drop(b);
    close_file(&path);
}
#[test]
fn serialization_time_bounds_and_coherent_read() {
    let s = store();
    bootstrap(&s);
    let now = {
        let c = s.guard().unwrap();
        s.observation(&c).unwrap().unix_seconds
    };
    let mut c = candidate(&s, 2, vec![put(b"k", b"value")]);
    c.time = Some(TimeGuard {
        not_before: None,
        before: Some(now),
    });
    assert!(matches!(
        s.commit_test(&prepared(c)).unwrap().decision,
        Decision::TimeGuardFailed { .. }
    ));
    assert_eq!(read_key(&s, b"k"), None);
    let r = Read {
        dataset: s.facts().dataset,
        addresses: vec![address(b"k")],
        time: Some(TimeGuard {
            not_before: Some(u64::MAX),
            before: None,
        }),
    };
    assert!(matches!(
        s.read_now(&r).unwrap(),
        ReadResult::TimeGuardFailed { .. }
    ));
    let mut c = candidate(&s, 3, vec![put(b"k", b"value")]);
    c.time = Some(TimeGuard {
        not_before: Some(now),
        before: None,
    });
    applied(&s, c);
}
#[test]
fn raw_order_range_exact_lengths_large_values_and_large_batch() {
    let s = store();
    bootstrap(&s);
    let big = vec![42; 17 * 1024 * 1024];
    let mut mutations: Vec<_> = (0..1200u32).map(|i| put(&i.to_be_bytes(), b"v")).collect();
    mutations.extend([
        put(b"\xff\0", b"x"),
        put(b"\xff\0\0", b"keep"),
        put(b"\xff\x01", b"x"),
        put(b"large", &big),
    ]);
    applied(&s, candidate(&s, 2, mutations));
    assert_eq!(read_key(&s, b"large").unwrap(), big);
    let mut r = scan(&s);
    r.prefix = vec![255];
    r.max_items = 10;
    let page = s.scan_now(&r).unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| r.0.key.as_slice())
            .collect::<Vec<_>>(),
        vec![b"\xff\0".as_slice(), b"\xff\0\0", b"\xff\x01"]
    );
    applied(
        &s,
        candidate(
            &s,
            3,
            vec![Mutation::DeleteRange {
                namespace: NamespaceId(NS),
                prefix: vec![255],
                exact_key_length: 2,
            }],
        ),
    );
    assert_eq!(read_key(&s, b"\xff\0"), None);
    assert_eq!(read_key(&s, b"\xff\x01"), None);
    assert!(read_key(&s, b"\xff\0\0").is_some());
    let c = s.guard().unwrap();
    assert_eq!(generation(&c, NS).unwrap(), 2);
}
/// Slot rows the store holds for `writer`, read natively.
fn slot_rows(s: &SqliteV4, writer: [u8; 16]) -> usize {
    let c = s.guard().unwrap();
    let n: i64 = c
        .query_row(
            "SELECT count(*) FROM slots WHERE writer=?1",
            [writer.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    usize::try_from(n).unwrap()
}
/// Replace WRITER's control row by an exact-predicated, self-fenced transition.
fn replace_writer(s: &SqliteV4, op: u128, epoch: u64, next: control::Writer) {
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let previous = {
        let c = s.guard().unwrap();
        super::get(&c, at.namespace, &at.key).unwrap().unwrap()
    };
    let mut c = candidate(
        s,
        op,
        vec![Mutation::Put {
            address: at.clone(),
            value: Secret::held(next.encode().unwrap().to_vec()),
        }],
    );
    c.id.execution_epoch = epoch;
    c.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(previous),
    });
    applied(s, c);
}
#[test]
fn partial_roll_keeps_rows_closure_deletes_them_and_late_copies_are_fenced() {
    let s = store();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"k", b"v")]));
    applied(&s, candidate(&s, 2, vec![put(b"k", b"v")]));
    assert_eq!(slot_rows(&s, WRITER), 1);
    // A partial epoch roll keeps the row: the slot row precedes fences and replays.
    replace_writer(
        &s,
        3,
        1,
        control::Writer {
            retired_through: 1,
            admitted_through: 2,
        },
    );
    assert_eq!(slot_rows(&s, WRITER), 1);
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    // Closure (retired_through == admitted_through) deletes every row of the writer.
    // Epoch 1 is retired now; the owner closes W under its admitted epoch 2.
    replace_writer(
        &s,
        4,
        2,
        control::Writer {
            retired_through: 2,
            admitted_through: 2,
        },
    );
    assert_eq!(slot_rows(&s, WRITER), 0);
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Fenced
    ));
    assert!(matches!(
        s.commit_test(&prepared(candidate(&s, 5, vec![put(b"x", b"v")])))
            .unwrap()
            .decision,
        Decision::Fenced
    ));
    assert_eq!(read_key(&s, b"k"), Some(b"v".to_vec()));
    assert_eq!(read_key(&s, b"x"), None);
    assert_eq!(slot_rows(&s, WRITER), 0, "a FENCED send records nothing");
    {
        let c = s.guard().unwrap();
        super::put(
            &c,
            control::NAMESPACE.0,
            &control::writer_key(WRITER),
            b"broken",
        )
        .unwrap();
    }
    assert_eq!(
        s.commit_test(&prepared(candidate(&s, 6, vec![put(b"x", b"v")])))
            .unwrap_err(),
        Failure::Corrupt
    );
}
#[test]
fn forbidden_control_mutations_and_generation_overflow_are_atomic() {
    let s = store();
    bootstrap(&s);
    let c = candidate(
        &s,
        2,
        vec![Mutation::Delete(Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        })],
    );
    assert_eq!(s.commit_test(&prepared(c)).unwrap_err(), Failure::Refused);
    let c = candidate(
        &s,
        3,
        vec![Mutation::Put {
            address: Address {
                namespace: control::GENERATION_NAMESPACE.0,
                key: NS.to_vec(),
            },
            value: Secret::held(1u64.to_le_bytes().to_vec()),
        }],
    );
    assert_eq!(s.commit_test(&prepared(c)).unwrap_err(), Failure::Refused);
    {
        let c = s.guard().unwrap();
        super::put(
            &c,
            control::GENERATION_NAMESPACE.0,
            &NS,
            &u64::MAX.to_le_bytes(),
        )
        .unwrap();
    }
    assert_eq!(
        s.commit_test(&prepared(candidate(&s, 4, vec![put(b"k", b"v")])))
            .unwrap_err(),
        Failure::Refused
    );
    assert_eq!(read_key(&s, b"k"), None);
}
#[test]
fn legacy_unknown_partial_and_unmarked_databases_are_not_modified() {
    for ddl in ["CREATE TABLE keys(id TEXT PRIMARY KEY, secret BLOB); INSERT INTO keys VALUES('old',x'736563726574')", "CREATE TABLE records(namespace BLOB,key BLOB,value BLOB)", "CREATE TABLE meta(key TEXT PRIMARY KEY,value BLOB); INSERT INTO meta VALUES('physical_format',x'01000000')"] {
        let (path,cfg)=file_settings();let c=Connection::open(&path).unwrap();c.execute_batch(ddl).unwrap();drop(c);
        let before=std::fs::read(&path).unwrap();assert!(opened(&cfg,&[],None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),before);close_file(&path);
    }
}

/// MIGRATE-ON-BOOT §5: a 1.5.5 store holding recoverable credentials is refused by the
/// recoverable gate when no host admits them for sealing (here: no host), before any write.
/// (The 1.5.5 capture without credentials now migrates: see the next test.)
#[test]
fn published_legacy_fixture_copy_refuses_without_data_change() {
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v6-release-1.0.6.db");
    let original = std::fs::read(&source).unwrap();
    let (path, cfg) = file_settings();
    std::fs::write(&path, &original).unwrap();
    let Err(refusal) = opened(&cfg, &[], None) else {
        panic!("recoverable rows with no admitting host must be refused")
    };
    assert!(refusal.starts_with("CONFIG"), "{refusal}");
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(std::fs::read(&source).unwrap(), original);
    close_file(&path);
    // Read-only WAL inspection may create locking sidecars on the disposable copy.
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
/// MIGRATE-ON-BOOT §5: `open` migrates the 1.5.5 capture in place before anything else reads
/// it; the native store it leaves opens as an empty dataset (IMPORT counts toward no emptiness
/// proof), Initialize admits it, and the IMPORT rows survive for core's records step.
#[test]
fn a_155_capture_migrates_at_open_and_serves_natively_with_its_import_rows() {
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/1.5.5/governance.db");
    let (path, cfg) = file_settings();
    std::fs::copy(&source, &path).unwrap();
    let s = opened(&cfg, &[], None).unwrap();
    assert_eq!(s.facts().durability, Durability::Local);
    assert_eq!(s.facts().physical_version, PHYSICAL_VERSION);
    let imported = |s: &SqliteV4| -> i64 {
        s.guard()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM records WHERE namespace=?1",
                [&control::IMPORT_NAMESPACE.0[..]],
                |r| r.get(0),
            )
            .unwrap()
    };
    let rows = imported(&s);
    assert!(rows > 1, "SUMMARY and the 1.5.5 rows");
    bootstrap(&s);
    applied(&s, candidate(&s, 2, vec![put(b"k", b"v")]));
    assert_eq!(read_key(&s, b"k"), Some(b"v".to_vec()));
    assert_eq!(imported(&s), rows);
    let dataset = s.facts().dataset;
    drop(s);
    // The next boot is the current path, the same dataset.
    let s = opened(&cfg, &[], None).unwrap();
    assert_eq!(s.facts().dataset, dataset);
    assert_eq!(imported(&s), rows);
    drop(s);
    close_file(&path);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
#[test]
fn instance_budget_is_explicitly_configurable_and_validated_without_opening() {
    assert!(SqliteV4::validate(br#"{"input_budget_bytes":0}"#).is_err());
    let s = opened(
        br#"{"db_path":":memory:","input_budget_bytes":12345}"#,
        &[],
        None,
    )
    .unwrap();
    assert_eq!(s.input_budget(), 12345);
    assert_eq!(s.facts().durability, Durability::Ephemeral);
}

#[test]
fn present_bad_root_is_corrupt_and_commit_failure_is_unknown_without_partial_effects() {
    let s = store();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"k", b"v")]));
    s.guard().unwrap().commit_hook(Some(|| true)).unwrap();
    assert_eq!(s.commit_test(&p).unwrap_err(), Failure::Unknown);
    s.guard()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    assert_eq!(read_key(&s, b"k"), None);
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    {
        let c = s.guard().unwrap();
        super::put(&c, control::NAMESPACE.0, control::DATASET_KEY, b"bad root").unwrap();
    }
    assert_eq!(
        s.commit_test(&prepared(candidate(&s, 3, vec![put(b"other", b"v")])))
            .unwrap_err(),
        Failure::Corrupt
    );
    assert!(matches!(
        s.commit_test(&p).unwrap().decision,
        Decision::Applied(_)
    ));
}

#[test]
fn settings_schema_matches_native_validation_without_opening() {
    let schema: serde_json::Value =
        serde_json::from_slice(include_bytes!("../settings.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for (text, accepted) in [
        (r#"{}"#, true),
        (r#"null"#, true),
        (r#"{"db_path":null,"busy_timeout_ms":null}"#, true),
        (
            r#"{"db_path":":memory:","busy_timeout_ms":0,"input_budget_bytes":1024}"#,
            true,
        ),
        (r#"{"db_path":" "}"#, false),
        (r#"{"db_path":1}"#, false),
        (r#"{"busy_timeout_ms":-1}"#, false),
        (r#"{"busy_timeout_ms":2147483648}"#, false),
        (r#"{"busy_timeout_ms":1.5}"#, false),
        (r#"{"input_budget_bytes":0}"#, false),
        (r#"{"unknown":0}"#, false),
        (r#"[]"#, false),
    ] {
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(validator.is_valid(&value), accepted, "schema {text}");
        assert_eq!(
            SqliteV4::validate(text.as_bytes()).is_ok(),
            accepted,
            "native validation {text}"
        );
    }
    assert!(SqliteV4::validate(b"").is_ok());
    assert!(SqliteV4::validate(br#"{"busy_timeout_ms":1e3}"#).is_err());
}
/// FIRST-START-TAKEOVER §2.9 (b), T17's store half: records in MIGRATE-ON-BOOT's import namespace
/// (written by this store's migrate with its own driver, before admission) do not make the dataset
/// non-empty for Initialize, and survive it untouched; a record in any other namespace still does.
#[test]
fn import_records_do_not_block_initialize_and_survive_it() {
    const IMPORT: [u8; 16] = *b"busbar.import.r0";
    let s = store();
    {
        let c = s.guard().unwrap();
        super::put(&c, IMPORT, b"summary", b"s").unwrap();
        super::put(&c, IMPORT, b"row", b"r").unwrap();
    }
    assert!(matches!(
        s.commit_test(&prepared(initialization(&s)))
            .unwrap()
            .decision,
        Decision::Applied(_)
    ));
    for (key, value) in [(&b"summary"[..], &b"s"[..]), (b"row", b"r")] {
        match s
            .read_now(&Read {
                dataset: s.facts().dataset,
                addresses: vec![Address {
                    namespace: IMPORT,
                    key: key.to_vec(),
                }],
                time: None,
            })
            .unwrap()
        {
            ReadResult::Values { values, .. } => assert_eq!(
                values[0].as_ref().map(|v| v.expose_own(&s.owner).clone()),
                Some(value.to_vec())
            ),
            _ => panic!("the import record reads back"),
        }
    }

    let other = store();
    {
        let c = other.guard().unwrap();
        super::put(&c, *b"busbar.kit.other", b"row", b"r").unwrap();
    }
    assert!(matches!(
        other
            .commit_test(&prepared(initialization(&other)))
            .unwrap()
            .decision,
        Decision::Fenced
    ));
}

/// WASTE-STORES W14 (test 7): a statement is compiled once per connection, not once per call.
/// The authorizer fires only while SQLite compiles (or re-compiles) a statement, so it counts
/// compiles. Installing it expires every prepared statement, so one warm round runs after it.
#[test]
fn warm_operations_compile_no_statements() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    let s = store();
    bootstrap(&s);
    let compiles = Arc::new(AtomicUsize::new(0));
    {
        let counter = Arc::clone(&compiles);
        let mut c = s.guard().unwrap();
        c.authorizer(Some(move |_: rusqlite::hooks::AuthContext<'_>| {
            counter.fetch_add(1, Ordering::Relaxed);
            rusqlite::hooks::Authorization::Allow
        }))
        .unwrap();
    }
    let round = |op: u128| {
        let key = op.to_le_bytes();
        let mut c = candidate(
            &s,
            op,
            vec![
                put(&key, b"v"),
                Mutation::Delete(address(b"gone")),
                Mutation::DeleteRange {
                    namespace: NamespaceId(NS),
                    prefix: b"range".to_vec(),
                    exact_key_length: 6,
                },
            ],
        );
        c.predicates.push(Predicate {
            address: address(&key),
            expected: ExpectedValue::Absent,
        });
        applied(&s, c);
        assert_eq!(read_key(&s, &key), Some(b"v".to_vec()));
        // First page (SCAN_FROM), then a second page after a key (SCAN_AFTER).
        let page = s.scan_now(&scan(&s)).unwrap();
        s.scan_now(&Scan {
            after: Some(key.to_vec()),
            generation: Some(page.generation),
            ..scan(&s)
        })
        .unwrap();
        let c = s.guard().unwrap();
        s.observation(&c).unwrap();
    };
    round(2);
    compiles.store(0, Ordering::Relaxed);
    for op in 3..103 {
        round(op);
    }
    assert_eq!(
        compiles.load(Ordering::Relaxed),
        0,
        "100 warm rounds (commit, read, two scan pages, clock) must compile no statement"
    );
}
/// WASTE-STORES W14: both scan statements seek the primary key and return rows in key order
/// without a sort, on the connection the store serves from.
#[test]
fn scans_search_the_primary_key_without_a_sort() {
    let s = store();
    bootstrap(&s);
    let c = s.guard().unwrap();
    for statement in [SCAN_FROM, SCAN_AFTER] {
        let mut st = c
            .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
            .unwrap();
        let detail: Vec<String> = st
            .query_map(params![NS.as_slice(), b"k".as_slice()], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            detail,
            ["SEARCH records USING PRIMARY KEY (namespace=? AND key>?)"],
            "{statement}"
        );
    }
}

// The scan used to filter with `substr(key,1,len(prefix))=prefix AND (after IS NULL OR key>after)`.
// It now seeks `key>=prefix` and stops at the first key outside the prefix. Pin every page shape
// against the former SQL over boundary keys (empty, 0x00/0xFF runs, prefix itself, neighbours).
#[test]
fn scan_seek_matches_former_substr_filter() {
    let s = store();
    bootstrap(&s);
    let keys: Vec<&[u8]> = vec![
        b"",
        b"\0",
        b"\0\0",
        b"\0\xff",
        b"a",
        b"a\0",
        b"ab",
        b"abc",
        b"abd",
        b"ac",
        b"b",
        b"\xfe",
        b"\xfe\xff",
        b"\xff",
        b"\xff\0",
        b"\xff\xff",
        b"\xff\xff\xff",
    ];
    {
        let c = s.guard().unwrap();
        for (i, k) in keys.iter().enumerate() {
            super::put(&c, NS, k, &[i as u8; 3]).unwrap();
        }
        // A neighbouring namespace must never leak into the scanned one.
        super::put(&c, [10; 16], b"a", b"other").unwrap();
        super::put(&c, [8; 16], b"\xff", b"other").unwrap();
    }
    let former = |prefix: &[u8], after: Option<&[u8]>| -> Vec<(Vec<u8>, Vec<u8>)> {
        let c = s.guard().unwrap();
        let mut st = c
            .prepare("SELECT key,value FROM records WHERE namespace=?1 AND substr(key,1,?2)=?3 AND (?4 IS NULL OR key>?4) ORDER BY key")
            .unwrap();
        st.query_map(
            params![NS.as_slice(), prefix.len() as i64, prefix, after],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    let mut prefixes: Vec<&[u8]> = keys.clone();
    prefixes.extend([b"\0\x01".as_slice(), b"abz", b"\xff\xff\xff\xff", b"z"]);
    let mut afters: Vec<Option<&[u8]>> = vec![None];
    afters.extend(prefixes.iter().map(|k| Some(*k)));
    for prefix in &prefixes {
        for after in &afters {
            let want = former(prefix, *after);
            for max_items in 1..=want.len() + 1 {
                let page = s
                    .scan_now(&Scan {
                        dataset: s.facts().dataset,
                        namespace: NamespaceId(NS),
                        prefix: prefix.to_vec(),
                        after: after.map(<[u8]>::to_vec),
                        generation: None,
                        allow_change: true,
                        max_items,
                        max_bytes: 1 << 20,
                    })
                    .unwrap();
                let got: Vec<_> = page
                    .rows
                    .iter()
                    .map(|(a, v)| (a.key.clone(), v.expose_own(&s.owner).clone()))
                    .collect();
                let n = want.len().min(max_items);
                assert_eq!(got, want[..n], "prefix {prefix:?} after {after:?}");
                assert_eq!(
                    page.next,
                    (want.len() > max_items).then(|| want[n - 1].0.clone()),
                    "prefix {prefix:?} after {after:?} max {max_items}"
                );
            }
        }
    }
}
// Range deletes add the bounds `[prefix, successor)` to the former `substr`/`length` filter. Pin the
// deleted set against the former statement over boundary prefixes and lengths.
#[test]
fn bounded_range_delete_matches_former_filter() {
    let s = store();
    let keys: Vec<Vec<u8>> = [
        &b""[..],
        b"\0",
        b"\0\0",
        b"\0\xff",
        b"a",
        b"a\0",
        b"a\xff",
        b"a\xff\xff",
        b"ab",
        b"abc",
        b"b",
        b"b\0",
        b"\xfe\xff",
        b"\xff",
        b"\xff\0",
        b"\xff\xff",
        b"\xff\xff\xff",
    ]
    .iter()
    .map(|k| k.to_vec())
    .chain(std::iter::once(vec![b'p'; 70]))
    .chain(std::iter::once([vec![b'p'; 64], vec![0xff; 6]].concat()))
    .chain(std::iter::once([vec![b'p'; 63], vec![b'q'; 7]].concat()))
    .collect();
    let mut prefixes = keys.clone();
    prefixes.extend([
        vec![b'p'; 64],
        vec![b'p'; 65],
        [vec![b'p'; 63], vec![0xff]].concat(),
    ]);
    let mut c = s.guard().unwrap();
    for k in &keys {
        super::put(&c, NS, k, b"v").unwrap();
        super::put(&c, [10; 16], k, b"v").unwrap();
    }
    let remaining = |c: &Connection| -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut st = c
            .prepare("SELECT namespace,key FROM records ORDER BY namespace,key")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for prefix in &prefixes {
        for length in 0..72i64 {
            let tx = c.transaction().unwrap();
            let n = tx
                .execute(
                    "DELETE FROM records WHERE namespace=?1 AND substr(key,1,?2)=?3 AND length(key)=?4",
                    params![NS.as_slice(), prefix.len() as i64, prefix, length],
                )
                .unwrap();
            let want = remaining(&tx);
            tx.rollback().unwrap();
            let tx = c.transaction().unwrap();
            assert_eq!(super::delete_range(&tx, NS, prefix, length).unwrap(), n);
            assert_eq!(remaining(&tx), want, "prefix {prefix:?} length {length}");
            tx.rollback().unwrap();
        }
    }
}

impl SqliteV4 {
    /// Test-only commit: each operation keys its own slot (seq 1), so a resend of the
    /// same op replays and another body at that op is OPID_CONFLICT; a candidate that
    /// proves itself single-shot travels self-fenced.
    pub(super) fn commit_test(
        &self,
        p: &PreparedCandidate<Own>,
    ) -> Result<Committed<Own>, Failure> {
        let slot = if SelfFenced::check(p).is_ok() {
            CommitSlot::decode(SLOT_SELF_FENCED, 0)
        } else {
            let op = p.candidate().id.operation;
            CommitSlot::decode(u32::from(u16::from_le_bytes([op[0], op[1]])), 1)
        };
        self.commit_now(p, slot.expect("valid test slot"))
    }
    /// Test-only commit at an explicit (slot, seq).
    fn commit_at(
        &self,
        p: &PreparedCandidate<Own>,
        slot: u32,
        seq: u64,
    ) -> Result<Committed<Own>, Failure> {
        self.commit_now(p, CommitSlot::decode(slot, seq).expect("valid test slot"))
    }
}

/// 8.9: the door decodes `(slot, seq)` into a `CommitSlot` before any read, so a slot
/// at or above `MAX_SLOTS`, or a self-fenced send with a nonzero sequence, is refused
/// before the store is called and touches nothing. The extremes the contract admits
/// are stored exactly, including a u64 sequence in SQLite's signed INTEGER.
#[test]
fn slot_fields_are_validated_before_the_store_and_extremes_round_trip() {
    assert!(CommitSlot::decode(MAX_SLOTS, 1).is_none());
    assert!(CommitSlot::decode(SLOT_SELF_FENCED, 1).is_none());
    assert!(CommitSlot::decode(0, 0).is_none());
    let s = store();
    bootstrap(&s);
    assert_eq!(
        slot_rows(&s, WRITER),
        0,
        "a self-fenced send records no row"
    );
    let p = prepared(candidate(&s, 9, vec![put(b"edge", b"1")]));
    for _ in 0..2 {
        assert!(matches!(
            s.commit_at(&p, MAX_SLOTS - 1, u64::MAX).unwrap().decision,
            Decision::Applied(_)
        ));
    }
    let lower = prepared(candidate(&s, 10, vec![put(b"edge", b"2")]));
    assert!(matches!(
        s.commit_at(&lower, MAX_SLOTS - 1, u64::MAX - 1)
            .unwrap()
            .decision,
        Decision::Stale
    ));
    assert_eq!(read_key(&s, b"edge"), Some(b"1".to_vec()));
    assert_eq!(slot_rows(&s, WRITER), 1);
}

/// 8.3: every evaluated verdict is recorded and an equal-sequence resend replays it,
/// with the original observation, even once the predicate or guard would pass.
#[test]
fn conflict_and_time_guard_verdicts_are_recorded_and_replayed() {
    let s = store();
    bootstrap(&s);
    let now = {
        let c = s.guard().unwrap();
        s.observation(&c).unwrap().unix_seconds
    };
    let mut guarded = candidate(&s, 11, vec![put(b"t", b"v")]);
    guarded.time = Some(TimeGuard {
        not_before: None,
        before: Some(now),
    });
    let guarded = prepared(guarded);
    let Decision::TimeGuardFailed { observed_at } = s.commit_test(&guarded).unwrap().decision
    else {
        panic!("time guard")
    };
    let Decision::TimeGuardFailed { observed_at: again } =
        s.commit_test(&guarded).unwrap().decision
    else {
        panic!("replayed time guard")
    };
    assert_eq!(again, observed_at);
    let mut conflict = candidate(&s, 12, vec![put(b"after", b"v")]);
    conflict.predicates.push(Predicate {
        address: address(b"gate"),
        expected: ExpectedValue::Exact(Secret::held(b"open".to_vec())),
    });
    let conflict = prepared(conflict);
    assert!(matches!(
        s.commit_test(&conflict).unwrap().decision,
        Decision::ConditionConflict
    ));
    applied(&s, candidate(&s, 13, vec![put(b"gate", b"open")]));
    assert!(matches!(
        s.commit_test(&conflict).unwrap().decision,
        Decision::ConditionConflict
    ));
    assert_eq!(read_key(&s, b"t"), None);
    assert_eq!(read_key(&s, b"after"), None);
    assert_eq!(slot_rows(&s, WRITER), 3);
}

/// The bootstrap empty-proof is "no records and no slot rows".
#[test]
fn initialization_cannot_regrant_a_slot_row_only_dataset() {
    let s = store();
    {
        let c = s.guard().unwrap();
        c.execute(
            "INSERT INTO slots VALUES(?1,0,1,zeroblob(32),1,0)",
            [WRITER.as_slice()],
        )
        .unwrap();
    }
    assert!(matches!(
        s.commit_test(&prepared(initialization(&s)))
            .unwrap()
            .decision,
        Decision::Fenced
    ));
    assert_eq!(slot_rows(&s, WRITER), 1);
}

/// 8.12: this build writes physical_version 2 and refuses a receipt-era (1) dataset
/// at open, with the explanation.
#[test]
fn receipt_era_dataset_is_refused_at_open_with_the_explanation() {
    const RECEIPT_ERA: &str = "CREATE TABLE receipts(writer BLOB NOT NULL CHECK(typeof(writer)='blob' AND length(writer)=16),operation BLOB NOT NULL CHECK(typeof(operation)='blob' AND length(operation)=16),fingerprint BLOB NOT NULL CHECK(typeof(fingerprint)='blob' AND length(fingerprint)=32),execution_epoch BLOB NOT NULL CHECK(typeof(execution_epoch)='blob' AND length(execution_epoch)=8),observed BLOB NOT NULL CHECK(typeof(observed)='blob' AND length(observed)=8),result BLOB NOT NULL CHECK(typeof(result)='blob'),PRIMARY KEY(writer,operation)) WITHOUT ROWID";
    let (path, cfg) = file_settings();
    let s = opened(&cfg, &[], None).unwrap();
    assert_eq!(s.facts().physical_version, 2);
    bootstrap(&s);
    drop(s);
    {
        let c = Connection::open(&path).unwrap();
        let format: Vec<u8> = c
            .query_row(
                "SELECT value FROM meta WHERE key='physical_format'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(format, 2u32.to_le_bytes());
        c.execute_batch(&format!(
            "DROP TABLE IF EXISTS slots; DROP TABLE IF EXISTS receipts; {RECEIPT_ERA};"
        ))
        .unwrap();
        c.execute(
            "UPDATE meta SET value=?1 WHERE key='physical_format'",
            [1u32.to_le_bytes().as_slice()],
        )
        .unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let Err(refusal) = opened(&cfg, &[], None) else {
        panic!("a receipt-era dataset must be refused")
    };
    assert!(
        refusal
            .contains("pre-release receipt-era dataset; recreate it or re-run the 1.5.5 migration"),
        "{refusal}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    close_file(&path);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// 8.13: the hit path (a slot that already has a row, the LIFO common case) runs the
/// same in-transaction statements as the receipt era (slot SELECT for receipt SELECT,
/// slot upsert for receipt INSERT) and nothing after COMMIT: no receipt collection.
#[test]
fn hit_path_statements_match_and_nothing_runs_after_commit() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    let s = store();
    bootstrap(&s);
    let log = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let sink = log.clone();
        s.guard()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        sink.lock().unwrap().push(sql.to_owned());
                    }
                }),
            )
            .unwrap();
    }
    let statements = |op: u128, seq: u64| {
        log.lock().unwrap().clear();
        let p = prepared(candidate(&s, op, vec![put(b"hot", &op.to_le_bytes())]));
        assert!(matches!(
            s.commit_at(&p, 7, seq).unwrap().decision,
            Decision::Applied(_)
        ));
        std::mem::take(&mut *log.lock().unwrap())
    };
    // First use of the slot, then its next lease: the hit path.
    for (op, seq) in [(20u128, 1), (21, 2)] {
        let trace = statements(op, seq);
        assert_eq!(
            trace.first().map(String::as_str),
            Some("BEGIN IMMEDIATE"),
            "{trace:?}"
        );
        let commit = trace
            .iter()
            .position(|sql| sql == "COMMIT")
            .unwrap_or_else(|| panic!("{trace:?}"));
        assert_eq!(
            trace.len() - commit - 1,
            0,
            "post-commit statements: {trace:?}"
        );
        if seq == 2 {
            // slot SELECT, clock, empty proof, root, writer, generation, put,
            // generation put, slot upsert: the receipt era's nine, one for one.
            assert_eq!(commit - 1, 9, "in-transaction statements: {trace:?}");
        }
    }
}

/// The SDK conformance subject: the real commit rule behind a host-side adapter.
mod conformance {
    use super::*;
    use busbar_contract::abi::sdk::store::v4::conformance as cases;
    use busbar_contract::plugin::TestKernelSeal;
    use std::sync::Arc;

    pub(super) struct Subject(pub(super) SqliteV4);

    fn own(value: &Secret<Vec<u8>>) -> Secret<Vec<u8>, Own> {
        Secret::held(value.expose(&TestKernelSeal).clone())
    }
    fn kernel(value: &Secret<Vec<u8>, Own>, owner: &Own) -> Secret<Vec<u8>> {
        Secret::new(value.expose_own(owner).clone())
    }
    fn candidate(host: &PreparedCandidate) -> PreparedCandidate<Own> {
        let c = host.candidate();
        PreparedCandidate::new(Candidate {
            id: c.id,
            codec: c.codec,
            predicates: c
                .predicates
                .iter()
                .map(|p| Predicate {
                    address: p.address.clone(),
                    expected: match &p.expected {
                        ExpectedValue::Absent => ExpectedValue::Absent,
                        ExpectedValue::Exact(v) => ExpectedValue::Exact(own(v)),
                    },
                })
                .collect(),
            mutations: c
                .mutations
                .iter()
                .map(|m| match m {
                    Mutation::Put { address, value } => Mutation::Put {
                        address: address.clone(),
                        value: own(value),
                    },
                    Mutation::Delete(a) => Mutation::Delete(a.clone()),
                    Mutation::DeleteRange {
                        namespace,
                        prefix,
                        exact_key_length,
                    } => Mutation::DeleteRange {
                        namespace: *namespace,
                        prefix: prefix.clone(),
                        exact_key_length: *exact_key_length,
                    },
                })
                .collect(),
            time: c.time,
            result: own(&c.result),
        })
        .unwrap()
    }

    impl PersistenceBackend for Subject {
        fn info(&self) -> BackendInfo {
            self.0.facts()
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            let answer = self.0.read_now(&request).map(|result| match result {
                ReadResult::Values {
                    observed_at,
                    values,
                } => ReadResult::Values {
                    observed_at,
                    values: values
                        .iter()
                        .map(|v| v.as_ref().map(|v| kernel(v, &self.0.owner)))
                        .collect(),
                },
                ReadResult::TimeGuardFailed { observed_at } => {
                    ReadResult::TimeGuardFailed { observed_at }
                }
            });
            Box::pin(async move { answer })
        }
        fn scan(&self, _: Arc<Scan>) -> Call<'_, Page> {
            Box::pin(async { Err(Failure::Unavailable) })
        }
        fn commit(&self, host: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            let (slot, seq) = key.wire();
            let answer = CommitSlot::decode(slot, seq)
                .ok_or(Failure::Refused)
                .and_then(|slot| self.0.commit_now(&candidate(&host), slot))
                .map(|committed| match committed.decision {
                    Decision::Applied(_) => Decision::Applied(Secret::new(Vec::new())),
                    Decision::ConditionConflict => Decision::ConditionConflict,
                    Decision::TimeGuardFailed { observed_at } => {
                        Decision::TimeGuardFailed { observed_at }
                    }
                    Decision::OpIdConflict => Decision::OpIdConflict,
                    Decision::Fenced => Decision::Fenced,
                    Decision::Stale => Decision::Stale,
                });
            Box::pin(async move { answer })
        }
        fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
            let answer = self.0.guard().and_then(|c| self.0.observation(&c));
            Box::pin(async move { answer })
        }
    }

    impl cases::Subject for Subject {
        fn backend(&self) -> &dyn PersistenceBackend {
            self
        }
        fn slot_rows(&self, writer: [u8; 16]) -> usize {
            super::slot_rows(&self.0, writer)
        }
        /// The clock is SQLite's own `unixepoch()`; this store has no test clock hook.
        fn jump_clock(&self, _: u64) -> bool {
            false
        }
    }

    fn subject() -> Subject {
        Subject(store())
    }
    /// Every subject call is answered synchronously, so polling to completion suffices.
    fn run(future: impl std::future::Future<Output = ()>) {
        let mut future = std::pin::pin!(future);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        while future.as_mut().poll(&mut cx).is_pending() {}
    }

    #[test]
    fn detached_original_after_reuse() {
        run(cases::detached_original_after_reuse(&subject()));
    }
    #[test]
    fn initialize_lost_reply() {
        run(cases::initialize_lost_reply(&subject()));
    }
    #[test]
    fn initialize_race_lost_reply() {
        run(cases::initialize_race_lost_reply(&subject()));
    }
    #[test]
    fn register_race() {
        run(cases::register_race(&subject()));
    }
    #[test]
    fn duplicate_and_conflict_replay() {
        run(cases::duplicate_and_conflict_replay(&subject()));
    }
    #[test]
    fn zombie_fenced_in_doubt() {
        run(cases::zombie_fenced_in_doubt(&subject()));
    }
    #[test]
    fn clean_exit_and_crash() {
        run(cases::clean_exit_and_crash(&subject()));
    }
    /// 8.10: 1M commits leave at most peak rows and no receipts table exists. SQLite's
    /// clock cannot be moved from a test, so the +48 h jump is not applied here.
    #[test]
    fn no_growth() {
        let subject = subject();
        run(async {
            assert!(!cases::no_growth(&subject, cases::NO_GROWTH_COMMITS, 64).await);
        });
        let c = subject.0.guard().unwrap();
        let receipts: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='receipts'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 0);
        let rows: i64 = c
            .query_row("SELECT count(*) FROM slots", [], |r| r.get(0))
            .unwrap();
        assert!(rows <= 64, "{rows} slot rows");
    }
}
