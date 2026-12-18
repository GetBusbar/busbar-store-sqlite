// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request path's own heap calls (ADDENDUM 3: no per-call buffer, no per-statement re-preparation), counted
//! by the SDK allocation watch on this thread only. Typed reply sinks are funded before counting; the
//! scan sink and each op are warmed before counting, so SQLite's statement cache and
//! the engine's reused buffers are warm.
//!
//! What remains is rusqlite's: every `prepare_cached` keys the statement it hands out by a fresh `Arc<str>`, so an
//! op makes exactly one heap call per statement it takes from the cache. SQLite's own memory is C `malloc`, not
//! counted here. The commit counts subtract the SDK's candidate decode (`try_decode_commit`, `try_prelude_order`),
//! measured on the same bytes.

use super::*;
use busbar_plugin_sdk::ffi::test_watch::Watch;
use busbar_plugin_sdk::typed::store::plumbing as slot;
use busbar_plugin_sdk::typed::store::{Read, Rows, Scan, Values};

#[global_allocator]
static WATCH: Watch = Watch::new();

/// Room for every answer below.
const ROOM: usize = 1 << 16;

/// Heap calls `f` makes on this thread.
fn heap_calls(f: impl FnOnce()) -> usize {
    WATCH.armed_here(b"", f).allocs
}

fn seed(e: &Engine, key: &[u8]) {
    e.connection()
        .execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![NS.as_slice(), key, b"value".as_slice()],
        )
        .unwrap();
}

fn read_request(keys: usize) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: unguarded(),
        },
    )
    .unwrap();
    for i in 0..keys {
        let key = [b'k', i as u8];
        w.put_pod_tail(
            wire::tag::ADDRESS,
            &wire::AddressRec { namespace: NS },
            &key,
        )
        .unwrap();
    }
    w.as_bytes().to_vec()
}

fn scan_request(max_rows: u32) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: NS,
            flags: 0,
            max_rows,
            generation: 0,
            max_bytes: u64::MAX,
        },
    )
    .unwrap();
    w.put(wire::tag::SCAN_PREFIX, b"s").unwrap();
    w.as_bytes().to_vec()
}

fn read_calls(e: &Engine, req: &[u8]) -> usize {
    let read = Read::parse(req).expect("read");
    let mut warm = Values::new();
    warm.reserve(ROOM);
    e.read_values(&read, &mut warm).expect("warm read");
    let mut out = Values::new();
    out.reserve(ROOM);
    heap_calls(|| e.read_values(&read, &mut out).expect("read"))
}

fn scan_calls(e: &Engine, req: &[u8]) -> usize {
    let scan = Scan::parse(req).expect("scan");
    let mut out = Rows::new();
    out.reserve(ROOM);
    // Warm both the engine page and the SDK's secure row scratch before counting.
    e.scan_rows(&scan, &mut out).expect("warm scan");
    heap_calls(|| e.scan_rows(&scan, &mut out).expect("scan"))
}

/// Decode before counting; subtract only the SDK namespace-order allocation the engine owns.
fn commit_calls(e: &Engine, c: &Candidate) -> usize {
    let bytes = encode(c);
    let fp = fp_of(&bytes);
    let Ok(decoded) = slot::try_decode_commit(Records::new(&bytes)) else {
        panic!("candidate");
    };
    let total = heap_calls(|| {
        let done = e.commit_candidate(&decoded, fp).expect("commit");
        assert_eq!(done.code, wire::COMMIT_APPLIED);
    });
    let sdk = heap_calls(|| {
        let _order = slot::try_prelude_order(
            decoded
                .mutations
                .iter()
                .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
        )
        .expect("namespace order");
    });
    total.checked_sub(sdk).expect("SDK order is included")
}

fn fenced_puts(seq: u64, n: u8) -> Candidate {
    let mut c = candidate(1, seq, (0..n).map(|i| put(&[b'p', i], b"v")).collect());
    c.fences = (0..n).map(|i| absent(&[b'f', i])).collect();
    c
}

#[test]
fn a_read_makes_one_heap_call_per_statement_whatever_its_address_count() {
    let e = engine();
    for i in 0..33u8 {
        seed(&e, &[b'k', i]);
    }
    let one = read_calls(&e, &read_request(1));
    let many = read_calls(&e, &read_request(33));
    println!("read heap calls: 1 address {one}, 33 addresses {many}");
    assert_eq!(one, many, "a read stages no addresses on the heap");
}

#[test]
fn a_scan_makes_one_heap_call_per_statement_whatever_its_row_count() {
    let e = engine();
    for i in 0..64u8 {
        seed(&e, &[b's', i]);
    }
    let one = scan_calls(&e, &scan_request(1));
    let many = scan_calls(&e, &scan_request(32));
    println!("scan heap calls: 1 row {one}, 32 rows {many}");
    assert_eq!(
        one, many,
        "a scan stages its page in the engine's reused buffer, not a buffer per row"
    );
}

#[test]
fn a_commit_prepares_each_statement_once_and_stages_no_generations_on_the_heap() {
    let e = engine();
    // Warm: every statement compiled, the reused buffers grown.
    assert_eq!(code(&e, &fenced_puts(1, 8)), wire::COMMIT_APPLIED);
    let one = commit_calls(&e, &fenced_puts(2, 1));
    let many = commit_calls(&e, &fenced_puts(3, 8));
    println!(
        "commit heap calls beyond the SDK decode: 1 fence + 1 put {one}, 8 fences + 8 puts {many}"
    );
    assert_eq!(
        one, many,
        "a commit takes each statement from the cache once and reuses its generation buffer"
    );
}

#[test]
fn a_commit_reuses_its_range_delete_statement() {
    let e = engine();
    let ranges = |seq, n: u8| {
        candidate(
            1,
            seq,
            (0..n).map(|i| Mutation::Range(NS, vec![i], 4)).collect(),
        )
    };
    assert_eq!(code(&e, &ranges(1, 8)), wire::COMMIT_APPLIED);
    assert_eq!(
        commit_calls(&e, &ranges(2, 1)),
        commit_calls(&e, &ranges(3, 8))
    );
}

#[test]
fn a_long_range_prefix_bound_is_no_fresh_buffer() {
    let e = engine();
    let range = |seq, len| candidate(1, seq, vec![Mutation::Range(NS, vec![b'p'; len], 175)]);
    // Warm, past the stack successor buffer.
    assert_eq!(code(&e, &range(1, 140)), wire::COMMIT_APPLIED);
    let calls = commit_calls(&e, &range(2, 70));
    println!("long-prefix range commit heap calls beyond the SDK decode: {calls}");
    assert_eq!(
        calls,
        commit_calls(&e, &range(3, 140)),
        "a long prefix's upper bound lives in the engine's reused buffer"
    );
}
