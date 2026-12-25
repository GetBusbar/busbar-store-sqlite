// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Direct engine tests over raw wire records (slots, fences, predicates, scans, budgets, and durability).

use crate::engine::Engine;
use crate::schema::PHYSICAL_VERSION;
use crate::settings::{settle, Settings};
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::records::{Rec, Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;

const DATASET: [u8; 16] = [7; 16];
const ATOMIC: [u8; 16] = [6; 16];
const AUTHORITY: [u8; 16] = [5; 16];
const NS: [u8; 16] = [9; 16];
const OTHER: [u8; 16] = [8; 16];
const WRITER: [u8; 16] = [2; 16];

#[path = "crash_tests.rs"]
mod crash_tests;
#[path = "engine_shim.rs"]
mod engine_shim;

#[path = "scan_reply_limit_tests.rs"]
mod scan_reply_limit_tests;

#[path = "capacity_tests.rs"]
mod capacity_tests;

#[cfg(feature = "test-alloc")]
#[path = "hot_path_alloc_tests.rs"]
mod hot_path_alloc_tests;

fn engine() -> Engine {
    engine_with(usize::MAX)
}

fn engine_with(budget: usize) -> Engine {
    let settings = settle(br#"{"db_path":":memory:"}"#)
        .expect("settings")
        .settings;
    Engine::open(&settings, budget, &mut identities()).expect("opens")
}

// (namespace, key, expected); `None` means ABSENT.
type Condition = ([u8; 16], Vec<u8>, Option<Vec<u8>>);

enum Mutation {
    Put([u8; 16], Vec<u8>, Vec<u8>),
    Delete([u8; 16], Vec<u8>),
    // (namespace, prefix, exact_length)
    Range([u8; 16], Vec<u8>, u64),
}

struct Candidate {
    dataset: [u8; 16],
    writer: [u8; 16],
    op: u8,
    slot: u32,
    seq: u64,
    guard: wire::TimeGuard,
    fences: Vec<Condition>,
    predicates: Vec<Condition>,
    mutations: Vec<Mutation>,
}

fn candidate(op: u8, seq: u64, mutations: Vec<Mutation>) -> Candidate {
    Candidate {
        dataset: DATASET,
        writer: WRITER,
        op,
        slot: 0,
        seq,
        guard: wire::TimeGuard {
            flags: 0,
            _r: 0,
            not_before: 0,
            before: 0,
        },
        fences: vec![],
        predicates: vec![],
        mutations,
    }
}

fn put(key: &[u8], value: &[u8]) -> Mutation {
    Mutation::Put(NS, key.to_vec(), value.to_vec())
}

fn absent(key: &[u8]) -> Condition {
    (NS, key.to_vec(), None)
}

fn exact(key: &[u8], value: &[u8]) -> Condition {
    (NS, key.to_vec(), Some(value.to_vec()))
}

fn condition(w: &mut Reply, record: u16, (ns, key, expected): &Condition) {
    let (tag, tail) = match expected {
        None => (wire::PREDICATE_ABSENT, vec![]),
        Some(value) => (wire::PREDICATE_EXACT, value.clone()),
    };
    let head = wire::PredicateRec {
        namespace: *ns,
        tag,
        key_len: key.len() as u32,
    };
    w.put_pod_tail(record, &head, &[key.as_slice(), tail.as_slice()].concat())
        .expect("a condition fits");
}

fn encode(c: &Candidate) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: c.dataset,
                writer: c.writer,
                operation: [c.op; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: c.slot,
            seq: c.seq,
            guard: c.guard,
        },
    )
    .expect("the head fits");
    for f in &c.fences {
        condition(&mut w, wire::tag::FENCE, f);
    }
    for p in &c.predicates {
        condition(&mut w, wire::tag::PREDICATE, p);
    }
    for m in &c.mutations {
        let (head, tail) = match m {
            Mutation::Put(ns, key, value) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_PUT,
                    key_len: key.len() as u32,
                    exact_length: 0,
                },
                [key.as_slice(), value.as_slice()].concat(),
            ),
            Mutation::Delete(ns, key) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_DELETE,
                    key_len: key.len() as u32,
                    exact_length: 0,
                },
                key.clone(),
            ),
            Mutation::Range(ns, prefix, len) => (
                wire::MutationRec {
                    namespace: *ns,
                    tag: wire::MUTATION_DELETE_RANGE,
                    key_len: prefix.len() as u32,
                    exact_length: *len,
                },
                prefix.clone(),
            ),
        };
        w.put_pod_tail(wire::tag::MUTATION, &head, &tail)
            .expect("a mutation fits");
    }
    w.put(wire::tag::RESULT, b"result")
        .expect("the result fits");
    w.as_bytes().to_vec()
}

fn fp_of(bytes: &[u8]) -> [u8; 32] {
    let mut fp = [0u8; 32];
    for (i, b) in bytes.iter().enumerate() {
        fp[i % 32] = fp[i % 32].wrapping_mul(31).wrapping_add(*b);
    }
    fp
}

fn first(reply: &Reply) -> Rec<'_> {
    Records::new(reply.as_bytes())
        .next_rec()
        .expect("an answer record")
        .expect("a well-formed record")
}

fn try_commit(e: &Engine, c: &Candidate) -> Result<wire::Committed, Fail> {
    let bytes = encode(c);
    let mut out = Reply::new();
    e.commit(&bytes, fp_of(&bytes), &mut out)?;
    let rec = first(&out);
    assert_eq!(rec.tag, wire::tag::COMMITTED);
    let done = rec.pod::<wire::Committed>().expect("a COMMITTED record");
    assert_eq!(
        done.authority, AUTHORITY,
        "every answer names the store's authority"
    );
    Ok(done)
}

fn commit(e: &Engine, c: &Candidate) -> wire::Committed {
    try_commit(e, c).expect("the commit answers")
}

fn code(e: &Engine, c: &Candidate) -> u32 {
    commit(e, c).code
}

fn now(e: &Engine) -> u64 {
    let mut out = Reply::new();
    e.clock(&DATASET, &mut out).expect("the clock answers");
    first(&out)
        .pod::<wire::ClockRec>()
        .expect("a CLOCK record")
        .observed_at
}

fn window(e: &Engine, from: i64, to: i64) -> wire::TimeGuard {
    let at = i64::try_from(now(e)).expect("a time");
    wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE | wire::TIME_BEFORE,
        _r: 0,
        not_before: u64::try_from(at + from).expect("a time"),
        before: u64::try_from(at + to).expect("a time"),
    }
}

fn read_at(
    e: &Engine,
    ns: [u8; 16],
    keys: &[&[u8]],
    guard: wire::TimeGuard,
) -> Option<Vec<Option<Vec<u8>>>> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard,
        },
    )
    .unwrap();
    for key in keys {
        w.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: ns }, key)
            .unwrap();
    }
    let mut out = Reply::new();
    e.read(w.as_bytes(), &mut out).expect("the read answers");
    let mut recs = Records::new(out.as_bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ReadDone>()
        .unwrap();
    assert_eq!(done.authority, AUTHORITY);
    assert!(
        done.observed_at.abs_diff(now(e)) <= 5,
        "the store's own clock"
    );
    if done.code == wire::READ_TIME_GUARD_FAILED {
        assert!(
            recs.next_rec().is_none(),
            "a failed guard answers no values"
        );
        return None;
    }
    assert_eq!(done.code, wire::READ_VALUES);
    let mut values = vec![];
    for _ in keys {
        let rec = recs.next_rec().unwrap().unwrap();
        assert_eq!(rec.tag, wire::tag::VALUE);
        let (head, tail) = rec.pod_tail::<wire::ValueRec>().unwrap();
        values.push((head.found == 1).then(|| tail.to_vec()));
    }
    assert!(recs.next_rec().is_none());
    Some(values)
}

fn unguarded() -> wire::TimeGuard {
    wire::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    }
}

fn get(e: &Engine, key: &[u8]) -> Option<Vec<u8>> {
    read_at(e, NS, &[key], unguarded())
        .expect("unguarded")
        .remove(0)
}

struct Page {
    code: u32,
    continuation: u32,
    generation: u64,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    next: Option<Vec<u8>>,
}

fn try_scan(
    e: &Engine,
    ns: [u8; 16],
    prefix: &[u8],
    after: Option<&[u8]>,
    generation: Option<u64>,
    max_rows: u32,
    max_bytes: u64,
) -> Result<Page, Fail> {
    let mut flags = 0;
    if after.is_some() {
        flags |= wire::SCAN_FLAG_AFTER;
    }
    if generation.is_some() {
        flags |= wire::SCAN_FLAG_GENERATION;
    }
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: ns,
            flags,
            max_rows,
            generation: generation.unwrap_or(0),
            max_bytes,
        },
    )
    .unwrap();
    w.put(wire::tag::SCAN_PREFIX, prefix).unwrap();
    if let Some(after) = after {
        w.put(wire::tag::SCAN_AFTER, after).unwrap();
    }
    let mut out = Reply::new();
    e.scan(w.as_bytes(), &mut out)?;
    let mut recs = Records::new(out.as_bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ScanDone>()
        .unwrap();
    let (mut rows, mut next) = (vec![], None);
    while let Some(rec) = recs.next_rec() {
        let rec = rec.unwrap();
        match rec.tag {
            wire::tag::ROW => {
                let (head, tail) = rec.pod_tail::<wire::RowRec>().unwrap();
                let (key, value) = tail.split_at(head.key_len as usize);
                rows.push((key.to_vec(), value.to_vec()));
            }
            wire::tag::NEXT => next = Some(rec.body.to_vec()),
            other => panic!("unexpected record {other:#x}"),
        }
    }
    Ok(Page {
        code: done.code,
        continuation: done.continuation,
        generation: done.generation,
        rows,
        next,
    })
}

fn scan(e: &Engine, prefix: &[u8], after: Option<&[u8]>, max_rows: u32) -> Page {
    try_scan(e, NS, prefix, after, None, max_rows, u64::MAX).expect("the scan answers")
}

fn is_invalid(fail: &Fail) -> bool {
    fail.code() == refused::R_INVALID
}

#[test]
fn a_first_commit_applies_and_a_replay_answers_the_recorded_verdict_at_its_original_time() {
    let e = engine();
    let c = candidate(1, 1, vec![put(b"k", b"v")]);
    let applied = commit(&e, &c);
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    assert!(applied.observed_at.abs_diff(now(&e)) <= 5);
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
    // Backdate the recorded slot timestamp so replay proves it returns the stored time rather than now.
    let recorded = applied.observed_at.saturating_sub(1_000);
    e.connection()
        .execute("UPDATE slots SET observed = ?1", [recorded as i64])
        .unwrap();
    let replay = commit(&e, &c);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, recorded)
    );
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
}

#[test]
fn a_replay_answers_its_record_even_when_its_conditions_no_longer_hold() {
    let e = engine();
    let mut c = candidate(1, 3, vec![put(b"k", b"v")]);
    c.predicates = vec![absent(b"k")];
    c.fences = vec![absent(b"fence")];
    let applied = commit(&e, &c);
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    // Another writer moves the fence; `k` now exists, so `absent(k)` would fail a fresh evaluation.
    let mut other = candidate(2, 1, vec![put(b"fence", b"moved")]);
    other.writer = [3; 16];
    assert_eq!(code(&e, &other), wire::COMMIT_APPLIED);
    let replay = commit(&e, &c);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, applied.observed_at),
        "replayed, not re-evaluated"
    );
    let mut earlier = candidate(3, 2, vec![put(b"k", b"w")]);
    earlier.predicates = vec![absent(b"k")];
    earlier.fences = vec![absent(b"fence")];
    assert_eq!(code(&e, &earlier), wire::COMMIT_STALE);
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
}

#[test]
fn an_equal_sequence_with_other_bytes_is_an_op_id_conflict_and_an_earlier_one_is_stale() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 5, vec![put(b"k", b"1")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(
        code(&e, &candidate(2, 5, vec![put(b"k", b"2")])),
        wire::COMMIT_OPID_CONFLICT
    );
    assert_eq!(
        code(&e, &candidate(3, 4, vec![put(b"k", b"3")])),
        wire::COMMIT_STALE
    );
    assert_eq!(get(&e, b"k"), Some(b"1".to_vec()), "neither wrote anything");
    assert_eq!(
        code(&e, &candidate(4, 6, vec![put(b"k", b"4")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"k"), Some(b"4".to_vec()));
}

#[test]
fn a_recorded_conflict_and_a_recorded_time_guard_failure_replay_as_they_were() {
    let e = engine();
    let mut conflict = candidate(1, 1, vec![put(b"k", b"v")]);
    conflict.predicates = vec![exact(b"k", b"never")];
    assert_eq!(code(&e, &conflict), wire::COMMIT_CONDITION_CONFLICT);
    // The predicate holds from here on, so only the recorded verdict still answers a conflict.
    let mut enable = candidate(4, 1, vec![put(b"k", b"never")]);
    enable.slot = 3;
    assert_eq!(code(&e, &enable), wire::COMMIT_APPLIED);
    assert_eq!(
        code(&e, &conflict),
        wire::COMMIT_CONDITION_CONFLICT,
        "replayed, not re-evaluated"
    );
    assert_eq!(get(&e, b"k"), Some(b"never".to_vec()));

    let before = |n: u64| wire::TimeGuard {
        flags: wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: n,
    };
    let mut open = candidate(2, 1, vec![put(b"k", b"v")]);
    open.slot = 1;
    open.guard = before(now(&e) + 3600);
    let applied = commit(&e, &open);
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    let mut late = candidate(3, 1, vec![put(b"k", b"w")]);
    late.slot = 2;
    late.guard = before(1);
    let failed = commit(&e, &late);
    assert_eq!(failed.code, wire::COMMIT_TIME_GUARD_FAILED);
    // Backdate the recorded slot timestamp so replay proves it returns the stored time rather than now.
    let recorded = failed.observed_at.saturating_sub(1_000);
    let backdated = e
        .connection()
        .execute(
            "UPDATE slots SET observed = ?1 WHERE slot = 2",
            [recorded as i64],
        )
        .unwrap();
    assert_eq!(backdated, 1, "the failed guard is recorded");
    let replay = commit(&e, &late);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_TIME_GUARD_FAILED, recorded)
    );
    assert_eq!(
        get(&e, b"k"),
        Some(b"v".to_vec()),
        "the failed guard wrote nothing"
    );
}

#[test]
fn slot_fields_outside_the_bounds_are_refused_and_touch_nothing() {
    let e = engine();
    let mut over = candidate(1, 1, vec![put(b"k", b"v")]);
    over.slot = wire::MAX_SLOTS;
    let mut zero_seq = candidate(2, 0, vec![put(b"k", b"v")]);
    zero_seq.slot = 3;
    let mut fenced_with_seq = candidate(3, 1, vec![put(b"k", b"v")]);
    fenced_with_seq.slot = wire::SLOT_SELF_FENCED;
    for c in [over, zero_seq, fenced_with_seq] {
        let fail = try_commit(&e, &c).expect_err("refused");
        assert!(is_invalid(&fail));
    }
    assert_eq!(get(&e, b"k"), None);
}

#[test]
fn a_self_fenced_commit_applies_without_a_slot_row_and_every_send_evaluates() {
    let e = engine();
    let mut c = candidate(1, 0, vec![put(b"k", b"v")]);
    c.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    c.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &c), wire::COMMIT_CONDITION_CONFLICT);
}

#[test]
fn a_candidate_for_another_dataset_is_refused() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.dataset = [1; 16];
    assert!(is_invalid(&try_commit(&e, &c).expect_err("refused")));
}

#[test]
fn a_failed_fence_answers_fenced_and_leaves_no_slot_record() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.slot = 1;
    c.fences = vec![exact(b"root", b"r1")];
    // Fence failure must take precedence over both a failing time guard and a failing predicate,
    // and must leave no slot record behind.
    let mut with_guard_and_pred = candidate(1, 1, vec![put(b"k", b"v")]);
    with_guard_and_pred.slot = 1;
    with_guard_and_pred.fences = vec![exact(b"root", b"r1")];
    with_guard_and_pred.guard = window(&e, 1000, 2000);
    with_guard_and_pred.predicates = vec![exact(b"missing", b"never")];
    assert_eq!(code(&e, &with_guard_and_pred), wire::COMMIT_FENCED);
    assert_eq!(code(&e, &c), wire::COMMIT_FENCED);
    assert_eq!(get(&e, b"k"), None);
    assert_eq!(
        code(&e, &candidate(2, 1, vec![put(b"root", b"r1")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
}

#[test]
fn a_fence_and_a_predicate_on_one_address_are_independent_sets() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"root", b"r1")])),
        wire::COMMIT_APPLIED
    );
    let mut c = candidate(2, 1, vec![put(b"k", b"v")]);
    c.fences = vec![exact(b"root", b"r1")];
    c.predicates = vec![exact(b"root", b"r1")];
    c.slot = 1;
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    for value in [&b""[..], b"other"] {
        let mut stale = candidate(3, 1, vec![put(b"k", b"w")]);
        stale.slot = 2;
        stale.fences = vec![exact(b"root", value)];
        assert_eq!(code(&e, &stale), wire::COMMIT_FENCED);
    }
}

#[test]
fn the_time_guard_is_judged_on_the_stores_own_clock_before_any_predicate() {
    let e = engine();
    let conflicting = vec![exact(b"k", b"absent-so-this-would-conflict")];
    let mut early = candidate(1, 1, vec![put(b"k", b"v")]);
    early.predicates = conflicting.clone();
    early.guard = window(&e, 1000, 2000);
    assert_eq!(code(&e, &early), wire::COMMIT_TIME_GUARD_FAILED);
    let mut inside = candidate(2, 1, vec![put(b"k", b"v")]);
    inside.slot = 1;
    inside.predicates = conflicting;
    inside.guard = window(&e, -1000, 1000);
    assert_eq!(code(&e, &inside), wire::COMMIT_CONDITION_CONFLICT);
    let mut after = candidate(3, 1, vec![put(b"k", b"v")]);
    after.slot = 2;
    after.guard = window(&e, -2000, -1000);
    assert_eq!(code(&e, &after), wire::COMMIT_TIME_GUARD_FAILED);
}

#[test]
fn predicates_see_the_pre_mutation_state_and_absent_means_never_written() {
    let e = engine();
    let mut c = candidate(1, 1, vec![put(b"k", b"1")]);
    c.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    let mut again = candidate(2, 1, vec![put(b"k", b"2")]);
    again.slot = 1;
    again.predicates = vec![absent(b"k")];
    assert_eq!(code(&e, &again), wire::COMMIT_CONDITION_CONFLICT);
    let mut swap = candidate(3, 1, vec![put(b"k", b"3")]);
    swap.slot = 2;
    swap.predicates = vec![exact(b"k", b"1")];
    assert_eq!(code(&e, &swap), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"k"), Some(b"3".to_vec()));
}

#[test]
fn a_put_then_a_delete_leaves_no_key_and_an_empty_value_is_a_value() {
    let e = engine();
    let c = candidate(
        1,
        1,
        vec![
            put(b"a", b"x"),
            Mutation::Delete(NS, b"a".to_vec()),
            put(b"b", b""),
        ],
    );
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"a"), None);
    assert_eq!(get(&e, b"b"), Some(vec![]));
}

#[test]
fn a_range_delete_removes_exactly_the_prefix_at_the_exact_length() {
    let e = engine();
    let seed = candidate(
        1,
        1,
        vec![
            put(b"pre", b"0"),
            put(b"pre1", b"1"),
            put(b"pre22", b"2"),
            put(b"other", b"3"),
        ],
    );
    assert_eq!(code(&e, &seed), wire::COMMIT_APPLIED);
    let mut cut = candidate(2, 1, vec![Mutation::Range(NS, b"pre".to_vec(), 4)]);
    cut.slot = 1;
    assert_eq!(code(&e, &cut), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"pre1"), None);
    for kept in [&b"pre"[..], b"pre22", b"other"] {
        assert!(get(&e, kept).is_some(), "{kept:?} stays");
    }
}

#[test]
fn each_applied_commit_bumps_the_generation_of_every_namespace_it_mutated_once() {
    let e = engine();
    assert_eq!(scan(&e, b"", None, 10).generation, 0);
    let c = candidate(1, 1, vec![put(b"a", b"1"), put(b"b", b"2")]);
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    assert_eq!(
        scan(&e, b"", None, 10).generation,
        1,
        "two puts, one namespace, one bump"
    );
    let mut other = candidate(
        2,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"y".to_vec())],
    );
    other.slot = 1;
    assert_eq!(code(&e, &other), wire::COMMIT_APPLIED);
    assert_eq!(scan(&e, b"", None, 10).generation, 1, "another namespace");
    let mut conflict = candidate(3, 1, vec![put(b"a", b"9")]);
    conflict.slot = 2;
    conflict.predicates = vec![absent(b"a")];
    assert_eq!(code(&e, &conflict), wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(scan(&e, b"", None, 10).generation, 1);
}

#[test]
fn a_generation_condition_reads_the_named_namespaces_generation() {
    let e = engine();
    let mut guard = candidate(
        1,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"y".to_vec())],
    );
    guard.predicates = vec![(wire::GENERATION_NS, NS.to_vec(), None)];
    assert_eq!(code(&e, &guard), wire::COMMIT_APPLIED);
    assert_eq!(
        code(&e, &candidate(2, 2, vec![put(b"a", b"1")])),
        wire::COMMIT_APPLIED
    );
    let mut stale = candidate(
        3,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"z".to_vec())],
    );
    stale.slot = 1;
    stale.predicates = vec![(wire::GENERATION_NS, NS.to_vec(), None)];
    assert_eq!(code(&e, &stale), wire::COMMIT_CONDITION_CONFLICT);
    let mut current = candidate(
        4,
        1,
        vec![Mutation::Put(OTHER, b"x".to_vec(), b"z".to_vec())],
    );
    current.slot = 2;
    current.predicates = vec![(
        wire::GENERATION_NS,
        NS.to_vec(),
        Some(1u64.to_le_bytes().to_vec()),
    )];
    assert_eq!(code(&e, &current), wire::COMMIT_APPLIED);
}

#[test]
fn a_slot_namespace_delete_range_closes_exactly_that_writers_slot_rows() {
    let e = engine();
    let other_writer = [3; 16];
    let a = candidate(1, 1, vec![put(b"a", b"1")]);
    let mut b = candidate(2, 1, vec![put(b"b", b"2")]);
    b.writer = other_writer;
    // `b` exists after the first commit, so only a kept slot row answers APPLIED again.
    b.predicates = vec![absent(b"b")];
    assert_eq!(code(&e, &a), wire::COMMIT_APPLIED);
    let first_b = commit(&e, &b);
    assert_eq!(first_b.code, wire::COMMIT_APPLIED);
    let mut close = candidate(
        9,
        0,
        vec![Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 20)],
    );
    close.writer = [4; 16];
    close.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &close), wire::COMMIT_APPLIED);
    let mut again = candidate(1, 1, vec![put(b"a", b"1")]);
    again.predicates = vec![absent(b"a")];
    assert_eq!(
        code(&e, &again),
        wire::COMMIT_CONDITION_CONFLICT,
        "evaluated, not replayed"
    );
    let replay = commit(&e, &b);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, first_b.observed_at)
    );
}

#[test]
fn slot_rows_never_sit_in_the_records_home() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"a", b"1")])),
        wire::COMMIT_APPLIED
    );
    let page = try_scan(&e, wire::SLOT_NS, b"", None, None, 10, u64::MAX).expect("answers");
    assert!(page.rows.is_empty());
    let read = read_at(&e, wire::SLOT_NS, &[&WRITER[..]], unguarded()).expect("unguarded");
    assert_eq!(read, vec![None]);
}

#[test]
fn the_sdk_decode_refuses_the_g2_shapes_before_the_engine_writes_anything() {
    let e = engine();
    let shapes = [
        Mutation::Put(wire::SLOT_NS, WRITER.to_vec(), b"x".to_vec()),
        Mutation::Delete(wire::SLOT_NS, vec![0; 20]),
        Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 21),
        Mutation::Range(wire::SLOT_NS, vec![], 20),
        Mutation::Range(wire::SLOT_NS, vec![1; 15], 20),
        Mutation::Put(wire::GENERATION_NS, NS.to_vec(), vec![1; 8]),
        Mutation::Delete(wire::GENERATION_NS, NS.to_vec()),
    ];
    for (i, m) in shapes.into_iter().enumerate() {
        let c = candidate(i as u8 + 1, 1, vec![m]);
        assert!(
            is_invalid(&try_commit(&e, &c).expect_err("refused")),
            "shape {i}"
        );
    }
    for key in [vec![], vec![1; 15], vec![1; 17], vec![1; 32]] {
        let mut c = candidate(20, 1, vec![put(b"k", b"v")]);
        c.predicates = vec![(wire::GENERATION_NS, key, None)];
        assert!(is_invalid(&try_commit(&e, &c).expect_err("refused")));
    }
    assert_eq!(get(&e, b"k"), None);
}

#[test]
fn a_read_names_a_value_per_address_in_order_and_the_guard_can_refuse_it() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"a", b"1"), put(b"c", b"")])),
        wire::COMMIT_APPLIED
    );
    let got = read_at(&e, NS, &[b"c", b"missing", b"a"], unguarded()).expect("unguarded");
    assert_eq!(got, vec![Some(vec![]), None, Some(b"1".to_vec())]);
    let late = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE,
        _r: 0,
        not_before: now(&e) + 3600,
        before: 0,
    };
    assert_eq!(read_at(&e, NS, &[b"a"], late), None);
}

fn seed(e: &Engine, keys: &[&[u8]]) {
    let puts = keys.iter().map(|k| put(k, k)).collect();
    assert_eq!(code(e, &candidate(100, 1, puts)), wire::COMMIT_APPLIED);
}

#[test]
fn scan_orders_raw_bytes_and_continues_after_an_exclusive_cursor() {
    let e = engine();
    seed(&e, &[b"b", b"a", b"ab", b"\xff", b"c"]);
    let page = scan(&e, b"", None, 3);
    assert_eq!(page.code, wire::SCAN_PAGE);
    assert_eq!(
        page.rows
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"a"[..], b"ab", b"b"]
    );
    assert_eq!(page.continuation, wire::SCAN_CONTINUE);
    assert_eq!(page.next.as_deref(), Some(&b"b"[..]));
    let tail =
        try_scan(&e, NS, b"", Some(b"b"), Some(page.generation), 10, u64::MAX).expect("continues");
    assert_eq!(
        tail.rows
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"c"[..], b"\xff"]
    );
    assert_eq!((tail.continuation, tail.next), (wire::SCAN_EXHAUSTED, None));
    let prefixed = scan(&e, b"a", None, 10);
    assert_eq!(prefixed.rows.len(), 2);
}

#[test]
fn a_continued_scan_whose_generation_moved_is_stale_unless_it_allows_change() {
    let e = engine();
    seed(&e, &[b"a", b"b"]);
    let page = scan(&e, b"", None, 1);
    let mut next = candidate(2, 1, vec![put(b"z", b"z")]);
    next.slot = 1;
    assert_eq!(code(&e, &next), wire::COMMIT_APPLIED);
    let stale =
        try_scan(&e, NS, b"", Some(b"a"), Some(page.generation), 10, u64::MAX).expect("answers");
    assert_eq!(stale.code, wire::SCAN_STALE);
    assert!(stale.rows.is_empty());
    assert_eq!(stale.generation, page.generation + 1);
    assert!(is_invalid(
        &try_scan(&e, NS, b"", Some(b"a"), None, 10, u64::MAX)
            .err()
            .expect("refused")
    ));
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 0, u64::MAX)
            .err()
            .expect("refused")
    ));
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 10, 0)
            .err()
            .expect("refused")
    ));
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: NS,
            flags: wire::SCAN_FLAG_AFTER
                | wire::SCAN_FLAG_GENERATION
                | wire::SCAN_FLAG_ALLOW_CHANGE,
            max_rows: 10,
            generation: page.generation,
            max_bytes: u64::MAX,
        },
    )
    .unwrap();
    w.put(wire::tag::SCAN_PREFIX, b"").unwrap();
    w.put(wire::tag::SCAN_AFTER, b"a").unwrap();
    let mut out = Reply::new();
    e.scan(w.as_bytes(), &mut out).expect("answers");
    let mut recs = Records::new(out.as_bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ScanDone>()
        .unwrap();
    assert_eq!(done.code, wire::SCAN_PAGE, "allowed to change, never stale");
    assert_eq!(done.generation, page.generation + 1);
    let mut keys: Vec<Vec<u8>> = vec![];
    while let Some(rec) = recs.next_rec() {
        let (head, tail) = rec.unwrap().pod_tail::<wire::RowRec>().unwrap();
        keys.push(tail[..head.key_len as usize].to_vec());
    }
    assert_eq!(keys, vec![b"b".to_vec(), b"z".to_vec()]);
}

#[test]
fn a_time_guard_with_unknown_flags_is_refused_by_read_and_commit() {
    let e = engine();
    let bad = || wire::TimeGuard {
        flags: 0x4,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
    c.guard = bad();
    assert!(
        is_invalid(&try_commit(&e, &c).expect_err("refused")),
        "a malformed guard is refused, never applied"
    );
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: bad(),
        },
    )
    .unwrap();
    assert!(is_invalid(
        &e.read(w.as_bytes(), &mut Reply::new())
            .expect_err("refused")
    ));
    assert_eq!(get(&e, b"k"), None, "nothing was written");
}

#[test]
fn a_read_or_scan_naming_another_dataset_is_refused() {
    let e = engine();
    seed(&e, &[b"a"]);
    let mut read = Reply::new();
    read.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: [1; 16],
            guard: unguarded(),
        },
    )
    .unwrap();
    read.put_pod_tail(
        wire::tag::ADDRESS,
        &wire::AddressRec { namespace: NS },
        b"a",
    )
    .unwrap();
    assert!(is_invalid(
        &e.read(read.as_bytes(), &mut Reply::new())
            .expect_err("another dataset")
    ));
    let mut scan = Reply::new();
    scan.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: [1; 16],
            namespace: NS,
            flags: 0,
            max_rows: 10,
            generation: 0,
            max_bytes: u64::MAX,
        },
    )
    .unwrap();
    scan.put(wire::tag::SCAN_PREFIX, b"").unwrap();
    assert!(is_invalid(
        &e.scan(scan.as_bytes(), &mut Reply::new())
            .expect_err("another dataset")
    ));
}

#[test]
fn an_exhausted_generation_refuses_the_commit_and_writes_nothing() {
    let e = engine();
    e.connection()
        .execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![
                wire::GENERATION_NS.as_slice(),
                NS.as_slice(),
                u64::MAX.to_le_bytes().as_slice()
            ],
        )
        .unwrap();
    assert!(is_invalid(
        &try_commit(&e, &candidate(1, 1, vec![put(b"k", b"v")])).expect_err("refused")
    ));
    assert_eq!(get(&e, b"k"), None);
    let slots: i64 = e
        .connection()
        .query_row("SELECT count(*) FROM slots", [], |r| r.get(0))
        .unwrap();
    assert_eq!(slots, 0, "not even the slot record");
}

#[test]
fn the_byte_budget_never_gives_a_false_exhaustion_or_an_oversized_page() {
    let e = engine();
    // Each row costs key + value = 2 + 2 bytes.
    seed(&e, &[b"aa", b"bb", b"cc"]);
    let page = try_scan(&e, NS, b"", None, None, 10, 8).expect("answers");
    assert_eq!(page.rows.len(), 2, "two rows fit in 8 bytes");
    assert_eq!(page.continuation, wire::SCAN_CONTINUE);
    assert_eq!(page.next.as_deref(), Some(&b"bb"[..]));
    let exact = try_scan(&e, NS, b"", None, None, 10, 12).expect("answers");
    assert_eq!(
        (exact.rows.len(), exact.continuation),
        (3, wire::SCAN_EXHAUSTED)
    );
    assert!(is_invalid(
        &try_scan(&e, NS, b"", None, None, 10, 3)
            .err()
            .expect("refused")
    ));
}

#[test]
fn bounded_page_selection_matches_a_full_sort_on_every_page() {
    let e = engine();
    let keys: Vec<Vec<u8>> = (0u8..40).map(|i| vec![b'k', i.wrapping_mul(37)]).collect();
    let puts = keys.iter().map(|k| put(k, b"v")).collect();
    assert_eq!(code(&e, &candidate(1, 1, puts)), wire::COMMIT_APPLIED);
    let mut sorted = keys.clone();
    sorted.sort();
    for size in [1u32, 3, 7, 40, 64] {
        let (mut seen, mut after, mut generation): (Vec<Vec<u8>>, Option<Vec<u8>>, Option<u64>) =
            (vec![], None, None);
        loop {
            let page =
                try_scan(&e, NS, b"k", after.as_deref(), generation, size, u64::MAX).expect("page");
            generation = Some(page.generation);
            seen.extend(page.rows.iter().map(|(k, _)| k.clone()));
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, sorted, "page size {size}");
    }
}

#[test]
fn info_states_a_local_dataset_and_clock_answers_the_same_authority() {
    let e = engine();
    let info = e.info_rec();
    assert_eq!(
        (info.dataset, info.atomic_domain, info.clock_authority),
        (DATASET, ATOMIC, AUTHORITY)
    );
    assert_eq!(info.physical_version, PHYSICAL_VERSION);
    assert_eq!(info.durability, wire::DUR_LOCAL);
    let mut out = Reply::new();
    e.clock(&DATASET, &mut out).expect("the clock answers");
    let clock = first(&out).pod::<wire::ClockRec>().unwrap();
    assert_eq!(clock.authority, AUTHORITY);
    assert!(clock.observed_at > 1_700_000_000, "SQLite's own UTC");
    let mut refused_out = Reply::new();
    assert!(e.clock(&[1; 16], &mut refused_out).is_err());
    assert!(e.clock(&[1; 3], &mut refused_out).is_err());
}

#[test]
fn a_request_over_the_input_budget_is_refused_before_it_is_decoded() {
    let small = candidate(2, 1, vec![]);
    let tight = engine_with(encode(&small).len());
    assert_eq!(
        code(&tight, &small),
        wire::COMMIT_APPLIED,
        "exactly the budget is accepted"
    );
    let big = candidate(1, 1, vec![put(b"k", &[0; 200])]);
    assert!(is_invalid(&try_commit(&tight, &big).expect_err("refused")));
}

#[test]
fn a_read_or_scan_over_the_input_budget_is_refused_and_exactly_the_budget_answers() {
    let mut read = Reply::new();
    read.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: unguarded(),
        },
    )
    .unwrap();
    read.put_pod_tail(
        wire::tag::ADDRESS,
        &wire::AddressRec { namespace: NS },
        b"k",
    )
    .unwrap();
    let mut scan = Reply::new();
    scan.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: NS,
            flags: 0,
            max_rows: 1,
            generation: 0,
            max_bytes: u64::MAX,
        },
    )
    .unwrap();
    scan.put(wire::tag::SCAN_PREFIX, b"").unwrap();
    let (read, scan) = (read.as_bytes(), scan.as_bytes());
    let exact = engine_with(read.len().max(scan.len()));
    exact
        .read(read, &mut Reply::new())
        .expect("the read is within the budget");
    exact
        .scan(scan, &mut Reply::new())
        .expect("the scan is within the budget");
    let tight = engine_with(read.len().min(scan.len()) - 1);
    assert!(is_invalid(
        &tight
            .read(read, &mut Reply::new())
            .expect_err("over budget")
    ));
    assert!(is_invalid(
        &tight
            .scan(scan, &mut Reply::new())
            .expect_err("over budget")
    ));
}

#[test]
fn an_entry_ends_a_transaction_a_failed_rollback_left_open() {
    let e = engine();
    e.connection()
        .execute_batch("BEGIN")
        .expect("an open transaction");
    assert!(!e.connection().is_autocommit());
    assert_eq!(get(&e, b"k"), None, "the read still answers");
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"k", b"v")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
}

#[test]
fn the_configured_busy_timeout_reaches_the_connection() {
    let settings = settle(br#"{"db_path":":memory:","busy_timeout_ms":250}"#)
        .expect("settings")
        .settings;
    let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("opens");
    let applied: i64 = e
        .connection()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .expect("the busy timeout");
    assert_eq!(applied, 250);
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(case: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("busbar-store-sqlite-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Self(dir)
    }
    fn settings(&self) -> Settings {
        let path = self.0.join("native.db");
        settle(
            serde_json::json!({ "db_path": path })
                .to_string()
                .as_bytes(),
        )
        .expect("settings")
        .settings
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identities() -> impl FnMut() -> Result<[u8; 16], String> {
    let mut ids = [DATASET, ATOMIC, AUTHORITY].into_iter();
    move || ids.next().ok_or("no identity".to_owned())
}

#[test]
fn a_reopened_file_keeps_its_identity_its_records_and_its_slot_rows() {
    let scratch = Scratch::new("restart");
    let settings = scratch.settings();
    let opened = {
        let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("creates");
        let mut c = candidate(1, 1, vec![put(b"k", b"v")]);
        // `k` exists after the first commit, so only a kept slot row answers APPLIED again.
        c.predicates = vec![absent(b"k")];
        let done = commit(&e, &c);
        assert_eq!(done.code, wire::COMMIT_APPLIED);
        (e.info_rec(), c, done.observed_at)
    };
    let mut other = || Ok([0xAA; 16]);
    let e = Engine::open(&settings, usize::MAX, &mut other).expect("reopens");
    let info = e.info_rec();
    assert_eq!(
        (info.dataset, info.atomic_domain, info.clock_authority),
        (
            opened.0.dataset,
            opened.0.atomic_domain,
            opened.0.clock_authority
        )
    );
    assert_eq!(opened.0.dataset, DATASET);
    let mut out = Reply::new();
    let bytes = encode(&opened.1);
    e.commit(&bytes, fp_of(&bytes), &mut out).expect("replays");
    let replay = first(&out).pod::<wire::Committed>().unwrap();
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, opened.2)
    );
    let mut out = Reply::new();
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: opened.0.dataset,
            guard: unguarded(),
        },
    )
    .unwrap();
    w.put_pod_tail(
        wire::tag::ADDRESS,
        &wire::AddressRec { namespace: NS },
        b"k",
    )
    .unwrap();
    e.read(w.as_bytes(), &mut out).expect("reads");
    let mut recs = Records::new(out.as_bytes());
    recs.next_rec().unwrap().unwrap();
    let (head, tail) = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod_tail::<wire::ValueRec>()
        .unwrap();
    assert_eq!((head.found, tail), (1, &b"v"[..]));
}

#[test]
fn an_open_creates_the_native_tables_and_the_1_5_5_barrier_and_nothing_else() {
    let scratch = Scratch::new("tables");
    drop(Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates"));
    let conn = rusqlite::Connection::open_with_flags(
        scratch.0.join("native.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(names, ["meta", "records", "slots", "store_revision"]);
    let triggers: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND name GLOB '__busbar_freeze_*'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(triggers, 3, "a 1.5.5 open of this file fails at its seed");
    let format: Vec<u8> = conn
        .query_row(
            "SELECT value FROM meta WHERE key='physical_format'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(format, PHYSICAL_VERSION.to_le_bytes());
}

#[cfg(unix)]
fn chmod_0600(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
fn chmod_0600(_path: &std::path::Path) {}

#[test]
fn a_file_that_is_not_this_builds_schema_is_refused_and_left_alone() {
    let scratch = Scratch::new("foreign");
    let path = scratch.0.join("native.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch("CREATE TABLE unrelated(x)").unwrap();
    }
    chmod_0600(&path);
    let before = std::fs::read(&path).unwrap();
    let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .err()
        .expect("refused");
    assert_eq!(fail.code(), refused::R_VERSION);
    assert!(fail.text().starts_with("UNKNOWN"));
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
}

#[test]
fn a_native_file_with_a_mistyped_meta_value_is_refused_as_unknown() {
    let scratch = Scratch::new("mistyped-meta");
    drop(Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates"));
    {
        let c = rusqlite::Connection::open(scratch.0.join("native.db")).unwrap();
        c.execute("UPDATE meta SET value=1 WHERE key='empty_origin'", [])
            .unwrap();
    }
    let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .err()
        .expect("refused");
    assert_eq!(fail.code(), refused::R_VERSION, "{}", fail.text());
    assert!(fail.text().starts_with("UNKNOWN"), "{}", fail.text());
}

#[test]
fn a_native_file_with_a_short_identity_is_refused_as_unknown() {
    let scratch = Scratch::new("short-identity");
    drop(Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates"));
    {
        let c = rusqlite::Connection::open(scratch.0.join("native.db")).unwrap();
        c.execute("UPDATE meta SET value=x'0102' WHERE key='dataset'", [])
            .unwrap();
    }
    let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .err()
        .expect("refused");
    assert_eq!(fail.code(), refused::R_VERSION, "{}", fail.text());
    assert!(fail.text().starts_with("UNKNOWN"), "{}", fail.text());
}

#[test]
fn a_file_that_is_not_sqlite_fails_with_sqlites_reason_and_is_left_alone() {
    let scratch = Scratch::new("not-sqlite");
    let path = scratch.0.join("native.db");
    std::fs::write(&path, [b'x'; 4096]).unwrap();
    chmod_0600(&path);
    let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .err()
        .expect("refused");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::failed::F_UNAVAILABLE);
    assert!(fail.text().contains("not a database"), "{}", fail.text());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        [b'x'; 4096],
        "nothing was written"
    );
}

#[test]
fn a_writers_slot_rows_are_bounded_by_its_slots_not_its_commits() {
    const PEAK: u32 = 8;
    let scratch = Scratch::new("growth");
    let e = Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates");
    for n in 1..=400u64 {
        let mut c = candidate((n % 200) as u8, n, vec![put(b"k", &n.to_le_bytes())]);
        c.slot = (n % u64::from(PEAK)) as u32;
        c.seq = n;
        assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    }
    let rows = |writer: [u8; 16]| -> i64 {
        let conn = rusqlite::Connection::open_with_flags(
            scratch.0.join("native.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        conn.query_row(
            "SELECT count(*) FROM slots WHERE writer=?1",
            [writer.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(rows(WRITER), i64::from(PEAK));
    let mut close = candidate(
        250,
        0,
        vec![Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 20)],
    );
    close.writer = [4; 16];
    close.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &close), wire::COMMIT_APPLIED);
    assert_eq!(rows(WRITER), 0, "a closure deletes the writer's rows");
}

#[test]
fn the_slot_extremes_the_wire_admits_are_stored_exactly() {
    let e = engine();
    let mut c = candidate(1, u64::MAX, vec![put(b"k", b"v")]);
    c.slot = wire::MAX_SLOTS - 1;
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    // A u64 sequence lives in SQLite's signed INTEGER bit for bit: the replay, an earlier send and a rival all judge right.
    assert_eq!(code(&e, &c), wire::COMMIT_APPLIED, "replay");
    let mut earlier = candidate(2, u64::MAX - 1, vec![put(b"k", b"w")]);
    earlier.slot = wire::MAX_SLOTS - 1;
    assert_eq!(code(&e, &earlier), wire::COMMIT_STALE);
    let mut rival = candidate(3, u64::MAX, vec![put(b"k", b"x")]);
    rival.slot = wire::MAX_SLOTS - 1;
    assert_eq!(code(&e, &rival), wire::COMMIT_OPID_CONFLICT);
}

#[test]
fn both_scan_statements_seek_the_primary_key_without_a_sort() {
    let e = engine();
    let c = e.connection();
    for statement in [crate::engine::SCAN_FROM, crate::engine::SCAN_AFTER] {
        let mut st = c
            .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
            .unwrap();
        let detail: Vec<String> = st
            .query_map(rusqlite::params![NS.as_slice(), b"k".as_slice()], |r| {
                r.get(3)
            })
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

#[test]
fn warm_operations_compile_no_statements() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let e = engine();
    let compiles = Arc::new(AtomicUsize::new(0));
    {
        let counter = Arc::clone(&compiles);
        let mut c = e.connection();
        c.authorizer(Some(move |_: rusqlite::hooks::AuthContext<'_>| {
            counter.fetch_add(1, Ordering::Relaxed);
            rusqlite::hooks::Authorization::Allow
        }))
        .unwrap();
    }
    let round = |op: u8| {
        let key = [op; 4];
        let mut c = candidate(
            op,
            u64::from(op),
            vec![
                put(&key, b"v"),
                Mutation::Delete(NS, b"gone".to_vec()),
                Mutation::Range(NS, b"range".to_vec(), 6),
            ],
        );
        c.predicates = vec![absent(&key)];
        assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
        assert_eq!(get(&e, &key), Some(b"v".to_vec()));
        // First page (SCAN_FROM), then a second page after a key (SCAN_AFTER).
        let page = scan(&e, b"", None, 1);
        try_scan(&e, NS, b"", Some(&key), Some(page.generation), 1, u64::MAX).expect("page");
        now(&e);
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

#[test]
fn scan_seek_matches_the_prefix_model() {
    let e = engine();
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
        let c = e.connection();
        for (i, k) in keys.iter().enumerate() {
            c.execute(
                "INSERT INTO records VALUES(?1,?2,?3)",
                rusqlite::params![NS.as_slice(), k, [i as u8; 3].as_slice()],
            )
            .unwrap();
        }
        // A neighbouring namespace must never leak into the scanned one.
        c.execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![[10u8; 16].as_slice(), b"a".as_slice(), b"other".as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![
                [8u8; 16].as_slice(),
                b"\xff".as_slice(),
                b"other".as_slice()
            ],
        )
        .unwrap();
    }
    let expected = |prefix: &[u8], after: Option<&[u8]>| -> Vec<(Vec<u8>, Vec<u8>)> {
        keys.iter()
            .enumerate()
            .filter(|(_, key)| key.starts_with(prefix) && after.is_none_or(|after| **key > after))
            .map(|(i, key)| (key.to_vec(), vec![i as u8; 3]))
            .collect()
    };
    let mut prefixes: Vec<&[u8]> = keys.clone();
    prefixes.extend([b"\0\x01".as_slice(), b"abz", b"\xff\xff\xff\xff", b"z"]);
    let mut afters: Vec<Option<&[u8]>> = vec![None];
    afters.extend(prefixes.iter().map(|k| Some(*k)));
    for prefix in &prefixes {
        for after in &afters {
            let want = expected(prefix, *after);
            for max_rows in 1..=want.len() + 1 {
                let flags = wire::SCAN_FLAG_ALLOW_CHANGE
                    | if after.is_some() {
                        wire::SCAN_FLAG_AFTER
                    } else {
                        0
                    };
                let mut w = Reply::new();
                w.put_pod(
                    wire::tag::SCAN_HEAD,
                    &wire::ScanHead {
                        dataset: DATASET,
                        namespace: NS,
                        flags,
                        max_rows: max_rows as u32,
                        generation: 0,
                        max_bytes: 1 << 20,
                    },
                )
                .unwrap();
                w.put(wire::tag::SCAN_PREFIX, prefix).unwrap();
                if let Some(after) = after {
                    w.put(wire::tag::SCAN_AFTER, after).unwrap();
                }
                let mut out = Reply::new();
                e.scan(w.as_bytes(), &mut out).expect("the scan answers");
                let mut recs = Records::new(out.as_bytes());
                recs.next_rec().unwrap().unwrap();
                let (mut got, mut next) = (vec![], None);
                while let Some(rec) = recs.next_rec() {
                    let rec = rec.unwrap();
                    if rec.tag == wire::tag::ROW {
                        let (head, tail) = rec.pod_tail::<wire::RowRec>().unwrap();
                        let (k, v) = tail.split_at(head.key_len as usize);
                        got.push((k.to_vec(), v.to_vec()));
                    } else {
                        next = Some(rec.body.to_vec());
                    }
                }
                let n = want.len().min(max_rows);
                assert_eq!(got, want[..n], "prefix {prefix:?} after {after:?}");
                assert_eq!(
                    next,
                    (want.len() > max_rows).then(|| want[n - 1].0.clone()),
                    "prefix {prefix:?} after {after:?} max {max_rows}"
                );
            }
        }
    }
}

#[test]
fn bounded_range_delete_matches_the_prefix_model() {
    let e = engine();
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
    let mut c = e.connection();
    for k in &keys {
        for ns in [NS, [10; 16]] {
            c.execute(
                "INSERT INTO records VALUES(?1,?2,?3)",
                rusqlite::params![ns.as_slice(), k, b"v".as_slice()],
            )
            .unwrap();
        }
    }
    let remaining = |c: &rusqlite::Connection| -> Vec<(Vec<u8>, Vec<u8>)> {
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
            let before = remaining(&c);
            let want: Vec<_> = before
                .iter()
                .filter(|(ns, key)| {
                    ns.as_slice() != NS || !key.starts_with(prefix) || key.len() as i64 != length
                })
                .cloned()
                .collect();
            let n = before.len() - want.len();
            let tx = c.transaction().unwrap();
            assert_eq!(
                crate::engine::delete_range(&tx, NS, prefix, length, &mut Vec::new()).unwrap(),
                n
            );
            assert_eq!(remaining(&tx), want, "prefix {prefix:?} length {length}");
            tx.rollback().unwrap();
        }
    }
}

#[test]
fn empty_key_survives_commit_lookup_and_scan_until_range_removal() {
    let e = engine();
    assert_eq!(
        code(
            &e,
            &candidate(1, 1, vec![put(b"", b"empty"), put(b"a", b"other")])
        ),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b""), Some(b"empty".to_vec()));
    assert_eq!(
        scan(&e, b"", None, 10).rows,
        vec![
            (vec![], b"empty".to_vec()),
            (b"a".to_vec(), b"other".to_vec())
        ]
    );
    assert_eq!(
        code(&e, &candidate(2, 2, vec![Mutation::Range(NS, vec![], 0)])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b""), None);
    assert_eq!(get(&e, b"a"), Some(b"other".to_vec()));
}

#[test]
fn long_range_prefix_keeps_a_precise_upper_bound() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    for leading in [b'a', 0xff] {
        let e = engine();
        let mut c = e.connection();
        let prefix = [vec![leading; 70], vec![0x10]].concat();
        for suffix in 0..2000u32 {
            let key = [vec![leading; 70], vec![0x20], suffix.to_be_bytes().to_vec()].concat();
            c.execute(
                "INSERT INTO records VALUES(?1,?2,?3)",
                rusqlite::params![NS.as_slice(), key, b"v".as_slice()],
            )
            .unwrap();
        }
        let steps = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&steps);
        c.progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
        assert_eq!(
            crate::engine::delete_range(&c, NS, &prefix, 75, &mut Vec::new()).unwrap(),
            0
        );
        c.progress_handler(0, None::<fn() -> bool>).unwrap();
        assert!(
            steps.load(Ordering::Relaxed) < 200,
            "range visited unrelated keys"
        );
    }
}

#[test]
fn file_uri_rw_never_creates_and_rwc_uses_the_decoded_path() {
    let fixture = crate::migrate_tests::scratch(crate::migrate_tests::RECOVERABLE);
    let path = fixture.with_file_name("new store.db");
    let uri = format!("file:{}?mode=rw", oss_promises::uri_path(&path));
    let mut settings = settle(br#"{"db_path":":memory:"}"#).unwrap().settings;
    settings.db_path = uri.clone();
    assert!(Engine::open(&settings, usize::MAX, &mut identities()).is_err());
    assert!(!path.exists());
    settings.db_path = format!("{uri}c");
    let first = Engine::open(&settings, usize::MAX, &mut identities()).unwrap();
    assert!(path.exists());
    drop(first);
    settings.db_path = uri;
    let existing = Engine::open(&settings, usize::MAX, &mut identities()).unwrap();
    drop(existing);
    settings.db_path = path.to_str().unwrap().to_owned();
    assert!(Engine::open(&settings, usize::MAX, &mut identities()).is_ok());
    // A `#` fragment ends the URI (SQLite ignores it): the same file, and a mode before it still reads `rw`.
    let fragment = format!("file:{}?mode=rw#prod", oss_promises::uri_path(&path));
    let location = crate::schema::configured_path(std::path::Path::new(&fragment))
        .unwrap_or_else(|_| panic!("{fragment} names a location"));
    assert_eq!(location.path, path.canonicalize().unwrap());
    assert!(!location.create, "mode=rw, not `rw#prod`");
}

#[test]
fn cold_db_maps_toobig_corrupt_and_constraint_codes() {
    use busbar_plugin_sdk::fail::failed;
    use rusqlite::{ffi, Error};

    for (code, expected) in [
        (ffi::SQLITE_BUSY, failed::F_BUSY),
        (ffi::SQLITE_LOCKED, failed::F_BUSY),
        (ffi::SQLITE_TOOBIG, failed::F_LIMIT),
        (ffi::SQLITE_CORRUPT, failed::F_INTERNAL),
        (ffi::SQLITE_CONSTRAINT, failed::F_INTERNAL),
    ] {
        let fail = crate::cold::db(Error::SqliteFailure(ffi::Error::new(code), None));
        assert_eq!(fail.code(), expected, "sqlite error code {code}");
    }
}

#[cfg(feature = "golden")]
fn test_cold_chain(prev: &[u8; 32], key: &[u8], value: &[u8]) -> Result<[u8; 32], String> {
    use busbar_plugin_sdk::host_side::entry::guard_fixed;
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    struct ChainHost;
    impl HostCrypto for ChainHost {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            CryptoOut::written(32, |out| {
                for (i, byte) in r.data.iter().enumerate() {
                    out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*byte);
                }
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            out.fill(0x55);
            Ok(())
        }
        fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
            Err(1)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    static HOST: busbar_plugin_sdk::host::Host = host::<ChainHost>();
    guard_fixed(1, 0, &mut [], |_| {
        crate::cold::chain(&HOST, prev, key, value)
    })
    .expect("entry guard")
}

#[cfg(not(feature = "golden"))]
fn test_cold_chain(prev: &[u8; 32], key: &[u8], value: &[u8]) -> Result<[u8; 32], String> {
    let mut out = *prev;
    for (i, b) in key.iter().chain(value).enumerate() {
        out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*b);
    }
    Ok(out)
}

std::thread_local! {
    static HASHED: std::cell::RefCell<Vec<(u32, Vec<u8>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[test]
fn the_migration_chain_hashes_the_previous_value_then_each_length_prefixed_part() {
    use busbar_plugin_sdk::host::{
        alg, crypto_status, CryptoReq, CryptoRet, Ctx, Host, HostFns, RawLent,
    };

    extern "C" fn record<'e>(_ctx: Ctx<'e>, req: &CryptoReq<'_>) -> CryptoRet<'e> {
        HASHED.with_borrow_mut(|seen| seen.push((req.alg, req.data.get().to_vec())));
        CryptoRet {
            status: crypto_status::OK,
            _r: 0,
            out: RawLent::EMPTY,
        }
    }

    let host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: Some(record),
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    // The recorder answers no digest, so the call fails; what it was asked to hash is the subject.
    assert!(crate::cold::chain(&host, &[0xAB; 32], b"key", b"value").is_err());
    let mut expected = vec![0xAB; 32];
    expected.extend(3u64.to_le_bytes());
    expected.extend(b"key");
    expected.extend(5u64.to_le_bytes());
    expected.extend(b"value");
    assert_eq!(HASHED.take(), [(alg::SHA256, expected)]);
}

/// `native-1.6.0.db` holds this build's on-disk format as released. Every other native file a test opens was made by
/// the same build, so only this one fails when `DDL` or `physical_format/` changes under the files already out there.
#[test]
fn a_released_native_file_opens_with_its_identity_records_and_slots() {
    let path = crate::migrate_tests::scratch("native-1.6.0.db");
    chmod_0600(&path);
    let settings = settle(
        serde_json::json!({ "db_path": path.as_ref() })
            .to_string()
            .as_bytes(),
    )
    .expect("settings")
    .settings;
    let mut never =
        || -> Result<[u8; 16], String> { panic!("a released file keeps its persisted identities") };
    let e = Engine::open(&settings, usize::MAX, &mut never)
        .unwrap_or_else(|fail| panic!("a released 1.6.0 file must open: {fail:?}"));
    let info = e.info_rec();
    assert_eq!(
        (info.dataset, info.atomic_domain, info.clock_authority),
        (DATASET, ATOMIC, AUTHORITY)
    );
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
    // Its slot row records sequence 2.
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"k", b"other")])),
        wire::COMMIT_STALE
    );
}

#[test]
fn identity_draw_retries_zero_but_fails_if_the_source_stays_zero() {
    let mut draws = [[0; 16], DATASET].into_iter();
    assert_eq!(
        crate::door::entropy(|| Ok(draws.next().unwrap())),
        Ok(DATASET)
    );

    let mut attempts = 0;
    let error = crate::door::entropy(|| {
        attempts += 1;
        assert!(attempts <= 8);
        Ok([0; 16])
    })
    .unwrap_err();
    assert_eq!(attempts, 8);
    assert_eq!(
        crate::door::fail_of(error).code(),
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE
    );
}

#[test]
fn end_to_end_migration_cold_chain_and_open_location_handoff() {
    use busbar_plugin_sdk::host::{crypto_status, CryptoRet, Host, HostFns, RawLent};

    extern "C" fn empty_crypto<'e>(
        _ctx: busbar_plugin_sdk::host::Ctx<'e>,
        _req: &busbar_plugin_sdk::host::CryptoReq<'_>,
    ) -> CryptoRet<'e> {
        CryptoRet {
            status: crypto_status::OK,
            _r: 0,
            out: RawLent::EMPTY,
        }
    }

    let unavailable_host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    assert!(crate::cold::random16(&unavailable_host)
        .unwrap_err()
        .starts_with("STORE:"));
    assert!(crate::cold::chain(&unavailable_host, &[0; 32], b"k", b"v")
        .unwrap_err()
        .starts_with("STORE:"));
    let empty_host = Host::new(
        0,
        HostFns {
            crypto: Some(empty_crypto),
            ..*unavailable_host.fns()
        },
    );
    assert!(crate::cold::chain(&empty_host, &[0; 32], b"k", b"v")
        .unwrap_err()
        .starts_with("STORE:"));

    let path = crate::migrate_tests::scratch(crate::migrate_tests::RECOVERABLE);
    chmod_0600(&path);
    let settings = settle(
        serde_json::json!({ "db_path": path.as_ref() })
            .to_string()
            .as_bytes(),
    )
    .expect("settings")
    .settings;
    let location = match settings.location() {
        Ok(loc) => loc,
        Err(fail) => panic!("location failed: {fail:?}"),
    };

    let mut mint = identities();
    let mut chain = |prev: &[u8; 32], key: &[u8], value: &[u8]| test_cold_chain(prev, key, value);
    let arm = crate::migrate::run_location(
        &location,
        &mut crate::migrate::Env {
            gate: &mut crate::migrate_tests::admit,
            mint: &mut mint,
            chain: &mut chain,
        },
        &crate::migrate_tests::quick(),
    );
    assert_eq!(arm, Ok(crate::migrate::Arm::Migrated));

    let mut never_mint =
        || -> Result<[u8; 16], String> { panic!("migrated store keeps its persisted identities") };
    let e = match Engine::open_location(&settings, usize::MAX, &mut never_mint, &location) {
        Ok(e) => e,
        Err(fail) => panic!("open_location failed: {fail:?}"),
    };
    assert!(!e.memory);
    {
        let conn = e.connection();
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        assert_eq!(
            conn.query_row("PRAGMA journal_size_limit", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            67_108_864
        );
    }

    let summary_key = crate::cells::key(crate::cells::table::SUMMARY, &[]);
    let summary = read_at(&e, wire::IMPORT_NS, &[&summary_key], unguarded())
        .expect("unguarded read")
        .remove(0);
    assert!(summary.is_some(), "SUMMARY row is readable via Engine");

    let page = try_scan(&e, wire::IMPORT_NS, b"", None, None, 100, u64::MAX).expect("scan");
    assert!(!page.rows.is_empty(), "IMPORT_NS rows scan cleanly");

    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"post-migrate", b"ok")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"post-migrate"), Some(b"ok".to_vec()));

    drop(e);
}

#[cfg(unix)]
fn settings_at(path: &std::path::Path) -> Settings {
    settle(
        serde_json::json!({ "db_path": path })
            .to_string()
            .as_bytes(),
    )
    .expect("settings")
    .settings
}

/// Opens through the door's `open_store` (the data step, then the engine), as the plugin does.
#[cfg(unix)]
fn open_store(settings: &Settings) -> Result<Engine, Fail> {
    let location = settings.location()?;
    let mut mint = identities();
    let mut chain = |prev: &[u8; 32], key: &[u8], value: &[u8]| test_cold_chain(prev, key, value);
    crate::door::open_store(
        settings,
        usize::MAX,
        &location,
        &mut crate::migrate::Env {
            gate: &mut crate::migrate_tests::admit,
            mint: &mut mint,
            chain: &mut chain,
        },
        &crate::migrate_tests::quick(),
    )
}

#[cfg(unix)]
#[test]
fn a_group_or_world_accessible_155_file_is_made_private_and_converted() {
    for mode in [0o644, 0o640, 0o604, 0o660] {
        let path = crate::migrate_tests::scratch(crate::migrate_tests::RECOVERABLE);
        oss_promises::chmod(&path, mode);
        let e = open_store(&settings_at(&path))
            .unwrap_or_else(|fail| panic!("a 1.5.5 file of mode {mode:o} opens: {fail:?}"));
        assert_eq!(oss_promises::mode_of(&path), 0o600, "mode {mode:o}");
        assert!(!e.memory);
        drop(e);
        assert!(!crate::migrate_tests::import(&path).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn a_foreign_file_is_refused_as_unknown_and_keeps_its_mode() {
    let scratch = Scratch::new("foreign-mode");
    let path = scratch.0.join("native.db");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE unrelated(x)")
        .unwrap();
    oss_promises::chmod(&path, 0o644);
    let before = std::fs::read(&path).unwrap();
    let fail = open_store(&scratch.settings()).err().expect("refused");
    assert_eq!(fail.code(), refused::R_VERSION, "{}", fail.text());
    assert!(fail.text().starts_with("UNKNOWN"), "{}", fail.text());
    assert_eq!(oss_promises::mode_of(&path), 0o644, "not this store's file");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
}

#[test]
fn a_file_backed_store_asks_the_drive_for_a_full_flush() {
    let scratch = Scratch::new("full-flush");
    let e = Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates");
    for pragma in ["fullfsync", "checkpoint_fullfsync"] {
        let on: i64 = e
            .connection()
            .query_row(&format!("PRAGMA {pragma}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(on, 1, "{pragma}");
    }
}

#[test]
fn nonzero_empty_catalog_fresh_init_and_corrupt_meta_invariants() {
    let scratch = Scratch::new("meta-invariants");
    let fresh_path = scratch.0.join("fresh-empty-catalog.db");
    {
        let c = rusqlite::Connection::open(&fresh_path).unwrap();
        c.execute_batch(
            "CREATE TABLE tmp(x); DROP TABLE tmp; PRAGMA user_version = 0; PRAGMA application_id = 0;",
        )
        .unwrap();
    }
    assert!(std::fs::metadata(&fresh_path).unwrap().len() > 0);
    chmod_0600(&fresh_path);
    let fresh_settings = settle(
        serde_json::json!({ "db_path": fresh_path })
            .to_string()
            .as_bytes(),
    )
    .expect("settings")
    .settings;
    let fresh_loc = match fresh_settings.location() {
        Ok(loc) => loc,
        Err(fail) => panic!("location failed: {fail:?}"),
    };
    let mut no_gate = |_: u64| -> Result<(), String> { panic!("fresh store asks no gate") };
    let mut no_mint = || -> Result<[u8; 16], String> { panic!("fresh detect mints nothing") };
    let mut no_chain =
        |_: &[u8; 32], _: &[u8], _: &[u8]| -> Result<[u8; 32], String> { panic!("no chain") };
    assert_eq!(
        crate::migrate::run_location(
            &fresh_loc,
            &mut crate::migrate::Env {
                gate: &mut no_gate,
                mint: &mut no_mint,
                chain: &mut no_chain,
            },
            &crate::migrate_tests::quick(),
        ),
        Ok(crate::migrate::Arm::Fresh)
    );
    let e = match Engine::open_location(&fresh_settings, usize::MAX, &mut identities(), &fresh_loc)
    {
        Ok(e) => e,
        Err(fail) => panic!("open_location on non-zero empty catalog failed: {fail:?}"),
    };
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"fresh", b"1")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"fresh"), Some(b"1".to_vec()));
    drop(e);

    let cases: [(&str, &str); 9] = [
        (
            "zero-id",
            "UPDATE meta SET value = zeroblob(16) WHERE key = 'dataset'",
        ),
        ("extra-meta", "INSERT INTO meta VALUES('extra', x'01')"),
        (
            "empty-origin-zero",
            "UPDATE meta SET value = x'00' WHERE key = 'empty_origin'",
        ),
        (
            "empty-origin-wide",
            "UPDATE meta SET value = x'0102' WHERE key = 'empty_origin'",
        ),
        ("nonempty-store-revision", ""),
        (
            "physical-format-zero",
            "UPDATE meta SET value = x'00000000' WHERE key = 'physical_format'",
        ),
        (
            "dropped-barrier-trigger",
            "DROP TRIGGER \"__busbar_freeze_delete_store_revision\"",
        ),
        (
            "recreated-table",
            "DROP TABLE slots; CREATE TABLE slots(writer BLOB, slot INTEGER, seq INTEGER, fp BLOB, \
             verdict INTEGER, observed INTEGER, PRIMARY KEY(writer, slot))",
        ),
        (
            "extra-trigger",
            "CREATE TRIGGER extra AFTER INSERT ON records BEGIN SELECT 1; END",
        ),
    ];
    for (label, sql) in cases {
        let db = scratch.0.join(format!("{label}.db"));
        let settings = settle(serde_json::json!({ "db_path": db }).to_string().as_bytes())
            .expect("settings")
            .settings;
        match Engine::open(&settings, usize::MAX, &mut identities()) {
            Ok(_) => {}
            Err(fail) => panic!("{label} init failed: {fail:?}"),
        }
        {
            let c = rusqlite::Connection::open(&db).unwrap();
            if label == "nonempty-store-revision" {
                let trigger_sql: String = c
                    .query_row(
                        "SELECT sql FROM sqlite_schema WHERE name='__busbar_freeze_insert_store_revision'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                c.execute_batch(
                    "DROP TRIGGER \"__busbar_freeze_insert_store_revision\"; \
                     INSERT INTO store_revision VALUES(0,0);",
                )
                .unwrap();
                c.execute_batch(&trigger_sql).unwrap();
            } else {
                c.execute_batch(sql).unwrap();
            }
        }
        let fail = match Engine::open(&settings, usize::MAX, &mut identities()) {
            Err(fail) => fail,
            Ok(_) => panic!("{label} should have been refused"),
        };
        assert_eq!(fail.code(), refused::R_VERSION, "{label}: {}", fail.text());
        if label == "physical-format-zero" {
            let mut never = |_: u64| -> Result<(), String> { panic!("no gate") };
            let refusal = crate::migrate_tests::go(
                db.to_str().unwrap(),
                &mut never,
                &crate::migrate_tests::quick(),
            )
            .unwrap_err();
            assert!(refusal.starts_with("UNSUPPORTED:"), "{refusal}");
        }
    }
}

#[test]
fn cells_round_trips_malformed_cases_and_u64_max_range_delete() {
    use crate::cells::{self, Cell, Malformed};
    use busbar_plugin_sdk::secure::SecureVec;

    let sample = [
        Cell::Null,
        Cell::Int(-42),
        Cell::Real(1.25_f64.to_bits()),
        Cell::Real(f64::NAN.to_bits()),
        Cell::Text("hello"),
        Cell::Blob(&[0, 1, 2, 255]),
        Cell::Blob(&[]),
    ];
    let encoded = cells::value(&sample);
    let mut secure = SecureVec::new();
    cells::encode_secure(&sample, &mut secure);
    assert_eq!(secure.as_slice(), encoded.as_slice());

    let decoded = cells::decode(&encoded).expect("valid cells");
    assert_eq!(decoded.len(), sample.len());
    for (got, want) in decoded.iter().zip(sample.iter()) {
        match (got, want) {
            (Cell::Null, Cell::Null) => {}
            (Cell::Int(a), Cell::Int(b)) => assert_eq!(a, b),
            (Cell::Real(a), Cell::Real(b)) => assert_eq!(a, b),
            (Cell::Text(a), Cell::Text(b)) => assert_eq!(a, b),
            (Cell::Blob(a), Cell::Blob(b)) => assert_eq!(a, b),
            other => panic!("cell mismatch: {other:?}"),
        }
    }

    let mut bad_pad = cells::value(&[Cell::Text("a")]);
    *bad_pad.last_mut().unwrap() = 1;

    let mut wrong_tag = cells::value(&[Cell::Null]);
    wrong_tag[0] ^= 1;

    let mut nonzero_rec_reserved = cells::value(&[Cell::Null]);
    nonzero_rec_reserved[2] = 1;

    let mut short_len = cells::value(&[Cell::Null]);
    short_len[4..8].copy_from_slice(&7u32.to_le_bytes());

    let mut nonzero_cell_reserved = cells::value(&[Cell::Null]);
    nonzero_cell_reserved[12] = 1;

    let mut null_with_tail = cells::value(&[Cell::Blob(&[1])]);
    null_with_tail[8..12].copy_from_slice(&wire::CELL_NULL.to_le_bytes());

    let mut short_int = cells::value(&[Cell::Blob(&[1, 2, 3, 4])]);
    short_int[8..12].copy_from_slice(&wire::CELL_INT.to_le_bytes());

    let mut short_real = cells::value(&[Cell::Blob(&[1, 2, 3, 4])]);
    short_real[8..12].copy_from_slice(&wire::CELL_REAL.to_le_bytes());

    let mut bad_utf8 = cells::value(&[Cell::Blob(&[0xff])]);
    bad_utf8[8..12].copy_from_slice(&wire::CELL_TEXT.to_le_bytes());

    let mut unknown_kind = cells::value(&[Cell::Null]);
    unknown_kind[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

    let truncated_body = &encoded[..encoded.len() - 1];
    for malformed in [
        &[0u8; 4][..],
        &wrong_tag,
        &nonzero_rec_reserved,
        &short_len,
        truncated_body,
        &bad_pad,
        &nonzero_cell_reserved,
        &null_with_tail,
        &short_int,
        &short_real,
        &bad_utf8,
        &unknown_kind,
    ] {
        assert_eq!(cells::visit(malformed, |_| {}).err(), Some(Malformed));
    }

    let e = engine();
    assert_eq!(
        code(
            &e,
            &candidate(1, 1, vec![put(b"pre", b"0"), put(b"pre1", b"1")])
        ),
        wire::COMMIT_APPLIED
    );
    let mut range_max = candidate(2, 2, vec![Mutation::Range(NS, b"pre".to_vec(), u64::MAX)]);
    range_max.slot = 1;
    assert_eq!(code(&e, &range_max), wire::COMMIT_APPLIED);
    assert_eq!(get(&e, b"pre"), Some(b"0".to_vec()));
    assert_eq!(get(&e, b"pre1"), Some(b"1".to_vec()));
    assert_eq!(scan(&e, b"", None, 10).generation, 2);
}

#[cfg(unix)]
#[test]
fn engine_open_refuses_loose_file_mode_with_r_config() {
    let scratch = Scratch::new("loose-mode");
    let path = scratch.0.join("native.db");
    drop(Engine::open(&scratch.settings(), usize::MAX, &mut identities()).expect("creates"));
    oss_promises::chmod(&path, 0o644);
    let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .err()
        .expect("refused");
    assert_eq!(fail.code(), refused::R_CONFIG, "{}", fail.text());
    assert!(fail.text().contains("0600"), "{}", fail.text());
}

#[cfg(unix)]
#[test]
fn dangling_symlink_db_path_creates_target_and_boots() {
    let scratch = Scratch::new("dangling-symlink");
    let target = scratch.0.join("target.db");
    let link = scratch.0.join("link.db");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let e = open_store(&settings_at(&link)).expect("dangling symlink boots");
    assert!(target.exists(), "target file was created");
    assert_eq!(oss_promises::mode_of(&target), 0o600);
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"k", b"v")])),
        wire::COMMIT_APPLIED
    );
    assert_eq!(get(&e, b"k"), Some(b"v".to_vec()));
    drop(e);
    let reopened = open_store(&settings_at(&link)).expect("reopens through symlink");
    assert_eq!(get(&reopened, b"k"), Some(b"v".to_vec()));
}

#[test]
fn put_that_cannot_fit_a_scan_page_is_refused_as_capacity() {
    let e = engine();
    let key = vec![b'k'; 512];
    let val = vec![b'v'; crate::engine::OUT_MAX - 768];
    let c = candidate(1, 1, vec![put(&key, &val)]);
    assert_eq!(code(&e, &c), wire::COMMIT_CAPACITY_REFUSED);
    assert!(scan(&e, b"", None, 10).rows.is_empty());
}

#[test]
fn opened_engine_enables_secure_delete_fast() {
    let e = engine();
    let mode: i64 = e
        .connection()
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, 2, "secure_delete=FAST reports 2");
}

#[path = "rc1_promises.rs"]
mod rc1_promises;

#[path = "oss_promises.rs"]
mod oss_promises;
