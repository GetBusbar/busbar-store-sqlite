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
        s.commit_now(&prepared(initialization(s))).unwrap().decision,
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
        s.commit_now(&prepared(c)).unwrap().decision,
        Decision::Applied(_)
    ))
}
#[test]
fn restart_preserves_identity_receipt_and_original_result() {
    let (path, cfg) = file_settings();
    let s = opened(&cfg, &[], None).unwrap();
    let info = s.facts();
    assert_eq!(info.durability, Durability::Local);
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"key", b"secret")]));
    let first = s.commit_now(&p).unwrap();
    drop(s);
    let s = opened(&cfg, &[], None).unwrap();
    assert_eq!(s.facts(), info);
    assert_eq!(read_key(&s, b"key"), Some(b"secret".to_vec()));
    let again = s.commit_now(&p).unwrap();
    assert_eq!(again.observed_at, first.observed_at);
    let Decision::Applied(v) = again.decision else {
        panic!()
    };
    assert_eq!(v.expose_own(&s.owner), b"result");
    let conflict = prepared(candidate(&s, 2, vec![put(b"key", b"other")]));
    assert!(matches!(
        s.commit_now(&conflict).unwrap().decision,
        Decision::OpIdConflict
    ));
    drop(s);
    close_file(&path);
}
#[test]
fn uninitialized_and_nonempty_missing_root_never_grant_authority() {
    let s = store();
    assert!(matches!(
        s.commit_now(&prepared(candidate(&s, 2, vec![put(b"a", b"b")])))
            .unwrap()
            .decision,
        Decision::ExpiredUnknown
    ));
    {
        let c = s.guard().unwrap();
        super::put(&c, NS, b"preexisting", b"x").unwrap();
    }
    assert!(matches!(
        s.commit_now(&prepared(initialization(&s)))
            .unwrap()
            .decision,
        Decision::ExpiredUnknown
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
        let one = scope.spawn(|| a.commit_now(&pa).unwrap());
        let two = scope.spawn(|| b.commit_now(&pb).unwrap());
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
        s.commit_now(&prepared(c)).unwrap().decision,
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
#[test]
fn closed_authority_replays_but_new_attempts_expire_and_malformed_fences_corrupt() {
    let s = store();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"k", b"v")]));
    s.commit_now(&p).unwrap();
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let previous = {
        let c = s.guard().unwrap();
        super::get(&c, at.namespace, &at.key).unwrap().unwrap()
    };
    let mut c = candidate(
        &s,
        3,
        vec![Mutation::Put {
            address: at.clone(),
            value: Secret::held(
                control::Writer {
                    retired_through: 1,
                    admitted_through: 1,
                }
                .encode()
                .unwrap()
                .to_vec(),
            ),
        }],
    );
    c.predicates.push(Predicate {
        address: at.clone(),
        expected: ExpectedValue::Exact(previous),
    });
    applied(&s, c);
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    assert!(matches!(
        s.commit_now(&prepared(candidate(&s, 4, vec![put(b"x", b"v")])))
            .unwrap()
            .decision,
        Decision::ExpiredUnknown
    ));
    {
        let c = s.guard().unwrap();
        super::put(&c, at.namespace, &at.key, b"broken").unwrap();
    }
    assert_eq!(
        s.commit_now(&prepared(candidate(&s, 5, vec![put(b"x", b"v")])))
            .unwrap_err(),
        Failure::Corrupt
    );
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::Applied(_)
    ));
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
    assert_eq!(s.commit_now(&prepared(c)).unwrap_err(), Failure::Refused);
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
    assert_eq!(s.commit_now(&prepared(c)).unwrap_err(), Failure::Refused);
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
        s.commit_now(&prepared(candidate(&s, 4, vec![put(b"k", b"v")])))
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

#[test]
fn receipt_gc_requires_durable_retirement_and_full_monotonic_horizon_after_restart() {
    use busbar_contract::abi::sdk::store::v4::retirement::MIN_RETENTION;
    let (path, cfg) = file_settings();
    let s = opened(&cfg, &[], None).unwrap();
    bootstrap(&s);
    let p = prepared(candidate(&s, 2, vec![put(b"k", b"v")]));
    s.commit_now(&p).unwrap();
    let at = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(WRITER).to_vec(),
    };
    let previous = {
        let c = s.guard().unwrap();
        super::get(&c, at.namespace, &at.key).unwrap().unwrap()
    };
    let mut close = candidate(
        &s,
        3,
        vec![Mutation::Put {
            address: at.clone(),
            value: Secret::held(
                control::Writer {
                    retired_through: 1,
                    admitted_through: 1,
                }
                .encode()
                .unwrap()
                .to_vec(),
            ),
        }],
    );
    close.predicates.push(Predicate {
        address: at,
        expected: ExpectedValue::Exact(previous),
    });
    applied(&s, close);
    let start = Instant::now();
    s.horizons.lock().unwrap().clear();
    {
        let mut c = s.guard().unwrap();
        s.collect_receipts(&mut c, start).unwrap();
        s.collect_receipts(
            &mut c,
            start + MIN_RETENTION - std::time::Duration::from_nanos(1),
        )
        .unwrap();
    }
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    drop(s);
    // Restart discards any old grace; even a large absolute wall time proves nothing.
    let s = opened(&cfg, &[], None).unwrap();
    let new_start = start + MIN_RETENTION;
    {
        let mut c = s.guard().unwrap();
        s.collect_receipts(&mut c, new_start).unwrap();
    }
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    {
        let mut c = s.guard().unwrap();
        s.collect_receipts(&mut c, new_start + MIN_RETENTION)
            .unwrap();
    }
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::ExpiredUnknown
    ));
    assert_eq!(read_key(&s, b"k"), Some(b"v".to_vec()));
    drop(s);
    close_file(&path);
}

#[test]
fn published_legacy_fixture_copy_refuses_without_data_change() {
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/1.5.5/governance.db");
    let original = std::fs::read(&source).unwrap();
    let (path, cfg) = file_settings();
    std::fs::write(&path, &original).unwrap();
    assert!(opened(&cfg, &[], None).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(std::fs::read(&source).unwrap(), original);
    close_file(&path);
    // Read-only WAL inspection may create locking sidecars on the disposable copy.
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
    assert_eq!(s.commit_now(&p).unwrap_err(), Failure::Unknown);
    s.guard()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    assert_eq!(read_key(&s, b"k"), None);
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
        Decision::Applied(_)
    ));
    {
        let c = s.guard().unwrap();
        super::put(&c, control::NAMESPACE.0, control::DATASET_KEY, b"bad root").unwrap();
    }
    assert_eq!(
        s.commit_now(&prepared(candidate(&s, 3, vec![put(b"other", b"v")])))
            .unwrap_err(),
        Failure::Corrupt
    );
    assert!(matches!(
        s.commit_now(&p).unwrap().decision,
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
        s.commit_now(&prepared(initialization(&s)))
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
            .commit_now(&prepared(initialization(&other)))
            .unwrap()
            .decision,
        Decision::ExpiredUnknown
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
