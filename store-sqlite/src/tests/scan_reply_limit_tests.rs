// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::record_size;

const REPLY_MAX: usize = 16 << 20;

fn insert(e: &Engine, key: &[u8], value_len: usize) {
    e.connection()
        .execute(
            "INSERT INTO records VALUES(?1,?2,zeroblob(?3))",
            rusqlite::params![NS.as_slice(), key, value_len as i64],
        )
        .unwrap();
}

fn encoded_size(page: &Page) -> usize {
    record_size(std::mem::size_of::<wire::ScanDone>()).unwrap()
        + page
            .rows
            .iter()
            .map(|(key, value)| {
                record_size(std::mem::size_of::<wire::RowRec>() + key.len() + value.len()).unwrap()
            })
            .sum::<usize>()
        + page
            .next
            .as_ref()
            .map_or(0, |key| record_size(key.len()).unwrap())
}

#[test]
fn oversized_scan_ceiling_still_paginates_with_a_stable_cursor() {
    let e = engine();
    for key in [b"a", b"b", b"c", b"d"] {
        insert(&e, key, 5 << 20);
    }
    let first = scan(&e, b"", None, u32::MAX);
    assert_eq!(first.rows.len(), 3);
    assert_eq!(first.next.as_deref(), Some(b"c".as_slice()));
    assert_eq!(first.continuation, wire::SCAN_CONTINUE);
    assert!(encoded_size(&first) <= REPLY_MAX);
    let second = try_scan(
        &e,
        NS,
        b"",
        first.next.as_deref(),
        Some(first.generation),
        u32::MAX,
        u64::MAX,
    )
    .unwrap();
    assert_eq!(second.rows.len(), 1);
    assert_eq!(second.rows[0].0, b"d");
    assert_eq!(second.continuation, wire::SCAN_EXHAUSTED);
    assert!(second.next.is_none());
}

#[test]
fn exact_final_row_boundary_requires_no_next_but_rolls_back_for_continuation() {
    let e = engine();
    let done = record_size(std::mem::size_of::<wire::ScanDone>()).unwrap();
    let small = record_size(std::mem::size_of::<wire::RowRec>() + 1).unwrap();
    let row_overhead = record_size(std::mem::size_of::<wire::RowRec>()).unwrap();
    let large_value = REPLY_MAX - done - small - row_overhead - 1;
    insert(&e, b"a", 0);
    insert(&e, b"b", large_value);
    let final_page = scan(&e, b"", None, u32::MAX);
    assert_eq!(final_page.rows.len(), 2);
    assert_eq!(encoded_size(&final_page), REPLY_MAX);
    assert!(final_page.next.is_none());
    insert(&e, b"c", 0);
    let first = scan(&e, b"", None, u32::MAX);
    assert_eq!(first.rows.len(), 1);
    assert_eq!(first.next.as_deref(), Some(b"a".as_slice()));
    let final_page = try_scan(
        &e,
        NS,
        b"",
        first.next.as_deref(),
        Some(first.generation),
        u32::MAX,
        u64::MAX,
    )
    .unwrap();
    assert_eq!(final_page.rows.len(), 2);
    assert_eq!(final_page.rows[0].0, b"b");
    assert_eq!(final_page.rows[1].0, b"c");
    assert_eq!(encoded_size(&final_page), REPLY_MAX);
    assert!(final_page.next.is_none());
}

#[test]
fn first_row_that_cannot_fit_the_encoded_reply_is_refused() {
    let e = engine();
    insert(&e, b"a", REPLY_MAX);
    let fail = try_scan(&e, NS, b"", None, None, u32::MAX, u64::MAX)
        .err()
        .expect("oversized row");
    assert!(is_invalid(&fail));
}
