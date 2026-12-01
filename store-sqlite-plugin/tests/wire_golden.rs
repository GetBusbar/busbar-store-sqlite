// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, info, then reads, scans, commits and clocks: values, pages, every commit verdict and
//! every refusal) was recorded from the image before its port to the typed interface, and the image must answer
//! exactly it. A changed byte fails here with the transcript.

mod golden;

use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use golden::{det, StoreOp};

const NS: [u8; 16] = *b"golden-namespace";
const OTHER: [u8; 16] = *b"golden-otherspce";

fn guard(flags: u32, not_before: u64, before: u64) -> wire::TimeGuard {
    wire::TimeGuard {
        flags,
        _r: 0,
        not_before,
        before,
    }
}

fn read(dataset: [u8; 16], g: wire::TimeGuard, keys: &[(&[u8; 16], &[u8])]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(wire::tag::READ_HEAD, &wire::ReadHead { dataset, guard: g })
        .expect("head");
    for (ns, key) in keys {
        r.put_pod_tail(
            wire::tag::ADDRESS,
            &wire::AddressRec { namespace: **ns },
            key,
        )
        .expect("address");
    }
    r.as_bytes().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn scan(
    dataset: [u8; 16],
    flags: u32,
    max_rows: u32,
    max_bytes: u64,
    generation: u64,
    prefix: &[u8],
    after: Option<&[u8]>,
) -> Vec<u8> {
    let mut r = Reply::new();
    let head = wire::ScanHead {
        dataset,
        namespace: NS,
        flags,
        max_rows,
        generation,
        max_bytes,
    };
    r.put_pod(wire::tag::SCAN_HEAD, &head).expect("head");
    r.put(wire::tag::SCAN_PREFIX, prefix).expect("prefix");
    if let Some(after) = after {
        r.put(wire::tag::SCAN_AFTER, after).expect("after");
    }
    r.as_bytes().to_vec()
}

enum Item<'a> {
    Fence(u32, &'a [u8], &'a [u8]),
    Pred(u32, &'a [u8], &'a [u8]),
    Put(&'a [u8], &'a [u8]),
    Del(&'a [u8]),
}

fn commit(
    dataset: [u8; 16],
    slot: u32,
    seq: u64,
    g: wire::TimeGuard,
    items: &[Item<'_>],
) -> Vec<u8> {
    let mut r = Reply::new();
    let head = wire::CandHead {
        id: wire::AttemptId {
            dataset,
            writer: [0x11; 16],
            operation: [0x22; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: wire::CODEC_VERSION,
        slot,
        seq,
        guard: g,
    };
    r.put_pod(wire::tag::CAND_HEAD, &head).expect("head");
    for item in items {
        match *item {
            Item::Fence(tag, key, expected) | Item::Pred(tag, key, expected) => {
                let rec_tag = if matches!(item, Item::Fence(..)) {
                    wire::tag::FENCE
                } else {
                    wire::tag::PREDICATE
                };
                let p = wire::PredicateRec {
                    namespace: NS,
                    tag,
                    key_len: key.len() as u32,
                };
                r.put_pod_tail(rec_tag, &p, &[key, expected].concat())
                    .expect("condition");
            }
            Item::Put(key, value) => {
                let m = wire::MutationRec {
                    namespace: NS,
                    tag: wire::MUTATION_PUT,
                    key_len: key.len() as u32,
                    exact_length: 0,
                };
                r.put_pod_tail(wire::tag::MUTATION, &m, &[key, value].concat())
                    .expect("put");
            }
            Item::Del(key) => {
                let m = wire::MutationRec {
                    namespace: NS,
                    tag: wire::MUTATION_DELETE,
                    key_len: key.len() as u32,
                    exact_length: 0,
                };
                r.put_pod_tail(wire::tag::MUTATION, &m, key)
                    .expect("delete");
            }
        }
    }
    r.put(wire::tag::RESULT, b"").expect("result");
    r.as_bytes().to_vec()
}

#[test]
fn the_wire_is_the_recorded_golden() {
    // `open` draws the dataset, the atomic domain and the authority, in that order.
    let ds = det::draw(1);
    let open = guard(0, 0, 0);
    let reqs: Vec<(u8, Vec<u8>)> = vec![
        (
            b'c',
            commit(
                ds,
                0,
                1,
                open,
                &[
                    Item::Put(b"a", b"alpha"),
                    Item::Put(b"b", b"bravo"),
                    Item::Put(b"c", b"charlie"),
                ],
            ),
        ),
        (
            b'c',
            commit(
                ds,
                0,
                1,
                open,
                &[
                    Item::Put(b"a", b"alpha"),
                    Item::Put(b"b", b"bravo"),
                    Item::Put(b"c", b"charlie"),
                ],
            ),
        ),
        (b'c', commit(ds, 0, 1, open, &[Item::Put(b"a", b"other")])),
        (
            b'c',
            commit(
                ds,
                0,
                2,
                open,
                &[
                    Item::Pred(wire::PREDICATE_ABSENT, b"a", b""),
                    Item::Put(b"x", b"x"),
                ],
            ),
        ),
        (
            b'c',
            commit(
                ds,
                0,
                3,
                open,
                &[
                    Item::Pred(wire::PREDICATE_EXACT, b"a", b"alpha"),
                    Item::Put(b"d", b"delta"),
                    Item::Del(b"c"),
                ],
            ),
        ),
        (b'c', commit(ds, 0, 2, open, &[])),
        (
            b'c',
            commit(
                ds,
                1,
                1,
                open,
                &[
                    Item::Fence(wire::PREDICATE_EXACT, b"a", b"nope"),
                    Item::Put(b"z", b"z"),
                ],
            ),
        ),
        (
            b'c',
            commit(
                ds,
                2,
                1,
                guard(wire::TIME_BEFORE, 0, 1),
                &[Item::Put(b"t", b"t")],
            ),
        ),
        (
            b'c',
            commit(
                ds,
                wire::SLOT_SELF_FENCED,
                0,
                open,
                &[Item::Put(b"e", b"echo")],
            ),
        ),
        (b'c', commit(ds, 7, 0, open, &[])),
        (b'c', commit([9; 16], 3, 1, open, &[])),
        (b'c', b"\x05\x00".to_vec()),
        (
            b'r',
            read(
                ds,
                open,
                &[
                    (&NS, b"a"),
                    (&NS, b"zz"),
                    (&OTHER, b"a"),
                    (&NS, b"d"),
                    (&NS, b"e"),
                ],
            ),
        ),
        (b'r', read(ds, open, &[])),
        (
            b'r',
            read(ds, guard(wire::TIME_NOT_BEFORE, 1 << 40, 0), &[(&NS, b"a")]),
        ),
        (b'r', read(ds, guard(8, 0, 0), &[(&NS, b"a")])),
        (b'r', read([9; 16], open, &[(&NS, b"a")])),
        (b'r', b"\x01\x02\x03".to_vec()),
        (b's', scan(ds, 0, 2, 1 << 20, 0, b"", None)),
        (b's', scan(ds, 0, 100, 1 << 20, 0, b"", None)),
        (b's', scan(ds, 0, 100, 6, 0, b"", None)),
        (
            b's',
            scan(
                ds,
                wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_ALLOW_CHANGE,
                2,
                1 << 20,
                0,
                b"",
                Some(b"b"),
            ),
        ),
        (
            b's',
            scan(
                ds,
                wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION,
                2,
                1 << 20,
                99,
                b"",
                Some(b"b"),
            ),
        ),
        (
            b's',
            scan(ds, wire::SCAN_FLAG_AFTER, 2, 1 << 20, 0, b"", Some(b"b")),
        ),
        (b's', scan(ds, 0, 0, 1 << 20, 0, b"", None)),
        (b's', scan(ds, 64, 2, 1 << 20, 0, b"", None)),
        (b's', scan(ds, 0, 10, 1 << 20, 0, b"d", None)),
        (b's', read(ds, open, &[])),
        (b'k', ds.to_vec()),
        (b'k', [9; 16].to_vec()),
        (b'k', b"short".to_vec()),
    ];
    let ops: Vec<StoreOp<'_>> = reqs
        .iter()
        .map(|(m, b)| match m {
            b'c' => StoreOp::Commit(b),
            b'r' => StoreOp::Read(b),
            b's' => StoreOp::Scan(b),
            _ => StoreOp::Clock(b),
        })
        .collect();
    let plugin = &busbar_store_sqlite::PLUGIN;
    let mut wire = golden::store(plugin, br#"{"db_path":":memory:"}"#, &ops, |_| Vec::new());
    wire += &golden::store(
        plugin,
        br#"{"db_path":":memory:","input_budget_bytes":5}"#,
        &[],
        |_| Vec::new(),
    );
    wire += &golden::store(
        plugin,
        br#"{"db_path":":memory:","legacy":true}"#,
        &[],
        |_| Vec::new(),
    );
    wire += &golden::store(
        plugin,
        br#"{"db_path":":memory:","input_budget_bytes":16777216}"#,
        &ops[..2],
        |_| Vec::new(),
    );
    let wire = redact(&wire);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

/// SQLite answers with its own clock (`unixepoch()`), which no host can fix, so the `observed_at` of every READ_DONE,
/// COMMITTED and CLOCK answer is zeroed before the transcript is compared. Every other byte is compared as answered.
fn redact(transcript: &str) -> String {
    let mut out = String::new();
    for line in transcript.lines() {
        let mut parts = line.splitn(3, ' ');
        let (label, status, hex) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let timed = ["read.", "commit.", "clock."]
            .iter()
            .any(|p| label.starts_with(p));
        let mut bytes: Vec<u8> = (0..hex.len() / 2)
            .map_while(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
            .collect();
        if timed && bytes.len() * 2 == hex.len() {
            let mut at = 0;
            while at + 8 <= bytes.len() {
                let tag = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
                let len = u32::from_le_bytes([
                    bytes[at + 4],
                    bytes[at + 5],
                    bytes[at + 6],
                    bytes[at + 7],
                ]) as usize;
                let body = at + 8;
                let zero = match tag {
                    0x0110 | 0x0115 => Some(body + 8),
                    0x0116 => Some(body),
                    _ => None,
                };
                if let Some(from) = zero {
                    if from + 8 <= bytes.len() && len >= 16 {
                        bytes[from..from + 8].fill(0);
                    }
                }
                at = body + len.div_ceil(8) * 8;
            }
        }
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        out.push_str(&format!("{label} {status} {hex}\n"));
    }
    out
}
