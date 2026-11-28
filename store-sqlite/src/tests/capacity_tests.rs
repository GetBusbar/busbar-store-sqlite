// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native SQLite size and rollback boundaries. These tests use SQLite's connection limit and
//! transaction hooks, never a substituted Store verdict or error-string classifier.

use super::*;
use busbar_plugin_sdk::records::{Full, Nested, Pod, U32s};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
use rusqlite::limits::Limit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// Frozen adopted wire value, so the regression commit runs against the preceding SDK producer.
const CAPACITY_REFUSED: u32 = 7;
const LENGTH: i32 = 1024;

type Slot = (Vec<u8>, i64, i64, Vec<u8>, i64, i64);

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    records: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    slots: Vec<Slot>,
    meta: Vec<(String, Vec<u8>)>,
}

fn snapshot(e: &Engine) -> Snapshot {
    let c = e.connection();
    let records = c
        .prepare("SELECT namespace,key,value FROM records ORDER BY namespace,key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let slots = c
        .prepare("SELECT writer,slot,seq,fp,verdict,observed FROM slots ORDER BY writer,slot")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let meta = c
        .prepare("SELECT key,value FROM meta ORDER BY key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    Snapshot {
        records,
        slots,
        meta,
    }
}

fn bounded(e: &Engine) {
    let c = e.connection();
    c.set_limit(Limit::SQLITE_LIMIT_LENGTH, LENGTH).unwrap();
    assert_eq!(c.limit(Limit::SQLITE_LIMIT_LENGTH).unwrap(), LENGTH);
}

fn count_rollbacks(e: &Engine) -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    e.connection()
        .rollback_hook(Some(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    count
}

#[test]
fn native_capacity_first_middle_final_effect_restores_all_rows() {
    for oversized in 0..3 {
        for first_slot in [false, true] {
            let e = engine();
            assert_eq!(
                code(&e, &candidate(1, 1, vec![put(b"old", b"kept")])),
                wire::COMMIT_APPLIED
            );
            let before = snapshot(&e);
            bounded(&e);
            let rolled_back = count_rollbacks(&e);
            let mut effects: Vec<_> = (0..3).map(|i| put(&[b'a' + i], b"small")).collect();
            effects[oversized] = put(&[b'a' + oversized as u8], &vec![1; LENGTH as usize + 1]);
            let mut attempt = candidate(2, if first_slot { 1 } else { 2 }, effects);
            if first_slot {
                attempt.slot = 1;
            }
            let done = commit(&e, &attempt);
            assert_eq!(done.code, CAPACITY_REFUSED);
            assert_eq!(done._r, 0);
            assert_eq!(done.authority, AUTHORITY);
            assert_eq!(rolled_back.load(Ordering::SeqCst), 1);
            assert!(e.connection().is_autocommit());
            assert_eq!(
                snapshot(&e),
                before,
                "effect {oversized}, first slot {first_slot}"
            );
        }
    }
}

/// Measure the actual complete SQLite record boundary, including its record header and namespace/key.
/// Every probe is a real native insert in a rolled-back transaction on this connection.
fn largest_value(e: &Engine) -> usize {
    let mut c = e.connection();
    let (mut fits, mut fails) = (0, LENGTH as usize + 1);
    while fits + 1 < fails {
        let size = (fits + fails) / 2;
        let tx = c.transaction().unwrap();
        let result = tx.execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![NS.as_slice(), b"k".as_slice(), vec![1u8; size]],
        );
        tx.rollback().unwrap();
        match result {
            Ok(_) => fits = size,
            Err(error) => {
                assert_eq!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::TooBig));
                fails = size;
            }
        }
    }
    assert!(fits > 0 && fits < LENGTH as usize);
    fits
}

#[test]
fn native_capacity_complete_row_boundary_applies_then_one_more_refuses() {
    let e = engine();
    bounded(&e);
    let boundary = largest_value(&e);
    let exact = candidate(1, 1, vec![put(b"k", &vec![1; boundary])]);
    assert_eq!(code(&e, &exact), wire::COMMIT_APPLIED);
    let before = snapshot(&e);
    let next = candidate(2, 2, vec![put(b"k", &vec![1; boundary + 1])]);
    assert_eq!(code(&e, &next), CAPACITY_REFUSED);
    assert_eq!(snapshot(&e), before);
    assert_eq!(
        code(&e, &exact),
        wire::COMMIT_APPLIED,
        "capacity cannot replace a persisted replay"
    );
}

#[test]
fn native_capacity_failed_rollback_never_answers_capacity() {
    let e = engine();
    let before = snapshot(&e);
    bounded(&e);
    e.connection()
        .authorizer(Some(|context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Transaction {
                    operation: TransactionOperation::Rollback
                }
            ) {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))
        .unwrap();
    let attempt = candidate(
        1,
        1,
        vec![
            put(b"small", b"written"),
            put(b"large", &vec![1; LENGTH as usize + 1]),
        ],
    );
    let bytes = encode(&attempt);
    let mut out = Reply::new();
    assert!(e.commit(&bytes, fp_of(&bytes), &mut out).is_err());
    assert!(out.as_bytes().is_empty());
    {
        let mut c = e.connection();
        assert!(!c.is_autocommit(), "native ROLLBACK really was denied");
        c.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        c.execute_batch("ROLLBACK").unwrap();
    }
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_drop_cleanup_cannot_replace_failed_explicit_rollback() {
    let e = engine();
    let before = snapshot(&e);
    bounded(&e);
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&rollbacks);
    e.connection()
        .authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Transaction {
                    operation: TransactionOperation::Rollback
                }
            ) && seen.fetch_add(1, Ordering::SeqCst) == 0
            {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))
        .unwrap();
    let attempt = candidate(
        1,
        1,
        vec![
            put(b"small", b"written"),
            put(b"large", &vec![1; LENGTH as usize + 1]),
        ],
    );
    let bytes = encode(&attempt);
    let mut out = Reply::new();
    assert!(e.commit(&bytes, fp_of(&bytes), &mut out).is_err());
    assert!(out.as_bytes().is_empty());
    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        2,
        "the rejected explicit rollback and successful Drop cleanup both ran"
    );
    assert!(e.connection().is_autocommit());
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_static_statement_toobig_is_not_candidate_capacity() {
    let e = engine();
    // Warm BEGIN IMMEDIATE, COMMIT, the PUT path and (through a replay, which rolls back) ROLLBACK, so the limit
    // below fails a statement inside the transaction (the first DELETE's preparation), not BEGIN or the cleanup.
    for _ in 0..2 {
        assert_eq!(
            code(&e, &candidate(1, 1, vec![put(b"small", b"value")])),
            wire::COMMIT_APPLIED
        );
    }
    let before = snapshot(&e);
    let old = e
        .connection()
        .set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 4)
        .unwrap();
    {
        let c = e.connection();
        let error = c
            .prepare("SELECT 1")
            .expect_err("native SQL text exceeds the limit");
        assert_eq!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::TooBig));
    }
    // DELETE was never prepared: its preparation hits the limit inside the transaction, after the slot and
    // generation reads. A static statement's TooBig is FAILED, never a COMMITTED capacity answer.
    let delete = candidate(2, 2, vec![Mutation::Delete(NS, b"small".to_vec())]);
    assert!(try_commit(&e, &delete).is_err());
    e.connection()
        .set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, old)
        .unwrap();
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_unrelated_oversized_stored_row_is_failure() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"existing", &vec![1; 2048])])),
        wire::COMMIT_APPLIED
    );
    let before = snapshot(&e);
    bounded(&e);
    let mut attempt = candidate(2, 2, vec![put(b"small", b"value")]);
    attempt.predicates.push(exact(b"existing", &vec![1; 2048]));
    assert!(try_commit(&e, &attempt).is_err());
    e.connection()
        .set_limit(Limit::SQLITE_LIMIT_LENGTH, 1_000_000)
        .unwrap();
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_commit_failure_is_unknown_for_applied_conflict_and_time_guard() {
    for verdict in 0..3 {
        let e = engine();
        let before = snapshot(&e);
        let commits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&commits);
        e.connection()
            .commit_hook(Some(move || {
                seen.fetch_add(1, Ordering::SeqCst);
                true
            }))
            .unwrap();
        let mut attempt = candidate(1, 1, vec![put(b"k", b"v")]);
        match verdict {
            1 => attempt.predicates.push(exact(b"missing", b"required")),
            2 => {
                attempt.guard = wire::TimeGuard {
                    flags: wire::TIME_BEFORE,
                    _r: 0,
                    not_before: 0,
                    before: 1,
                }
            }
            _ => {}
        }
        assert!(try_commit(&e, &attempt).is_err());
        assert_eq!(commits.load(Ordering::SeqCst), 1, "the actual COMMIT ran");
        assert_eq!(snapshot(&e), before);
    }
}

#[test]
fn native_capacity_disk_pressure_is_failure_without_effects() {
    let e = engine();
    let before = snapshot(&e);
    {
        let c = e.connection();
        let pages: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        let cap: i64 = c
            .query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(cap, pages);
    }
    let effects = (0u32..100)
        .map(|i| put(&i.to_le_bytes(), &[1; 1000]))
        .collect();
    assert!(try_commit(&e, &candidate(1, 1, effects)).is_err());
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_self_fenced_rollback_restores_deleted_slots_and_records() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"old", b"kept")])),
        wire::COMMIT_APPLIED
    );
    let before = snapshot(&e);
    bounded(&e);
    let mut attempt = candidate(
        2,
        0,
        vec![
            Mutation::Range(wire::SLOT_NS, WRITER.to_vec(), 20),
            Mutation::Delete(NS, b"old".to_vec()),
            put(b"large", &vec![1; LENGTH as usize + 1]),
        ],
    );
    attempt.slot = wire::SLOT_SELF_FENCED;
    assert_eq!(code(&e, &attempt), CAPACITY_REFUSED);
    assert_eq!(snapshot(&e), before);
}

#[test]
fn native_capacity_small_replacement_of_old_large_value_is_not_capacity() {
    let e = engine();
    assert_eq!(
        code(&e, &candidate(1, 1, vec![put(b"k", &vec![1; 2048])])),
        wire::COMMIT_APPLIED
    );
    bounded(&e);
    assert_eq!(
        code(&e, &candidate(2, 2, vec![put(b"k", b"small")])),
        wire::COMMIT_APPLIED
    );
}

/// Only the output sink fails. The engine still executes the real native transaction.
struct FullOutput;

impl Writer for FullOutput {
    fn put(&mut self, _: u16, _: &[u8]) -> Result<(), Full> {
        Err(Full)
    }
    fn put_parts(&mut self, _: u16, _: &[&[u8]]) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        _: u16,
        _: &T,
        _: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        Err(Full)
    }
    fn put_u32s(
        &mut self,
        _: u16,
        _: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pod<T: Pod>(&mut self, _: u16, _: &T) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pod_tail<T: Pod>(&mut self, _: u16, _: &T, _: &[u8]) -> Result<(), Full> {
        Err(Full)
    }
    fn put_text(&mut self, _: u16, _: &str) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pair(&mut self, _: u16, _: &str, _: &[u8]) -> Result<(), Full> {
        Err(Full)
    }
    fn put_fact(&mut self, _: u32, _: u64) -> Result<(), Full> {
        Err(Full)
    }
    fn put_fact_text(&mut self, _: u32, _: &str) -> Result<(), Full> {
        Err(Full)
    }
    fn put_metric(&mut self, _: u32, _: u32, _: f64, _: &[&str]) -> Result<(), Full> {
        Err(Full)
    }
    fn put_nested(
        &mut self,
        _: u16,
        _: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        Err(Full)
    }
}

#[test]
fn native_capacity_reply_failure_keeps_committed_replay_and_rolled_back_state_distinct() {
    for oversized in [false, true] {
        let e = engine();
        bounded(&e);
        let before = snapshot(&e);
        let value = vec![1; if oversized { LENGTH as usize + 1 } else { 10 }];
        let attempt = candidate(1, 1, vec![put(b"k", &value)]);
        let bytes = encode(&attempt);
        assert!(e.commit(&bytes, fp_of(&bytes), &mut FullOutput).is_err());
        if oversized {
            assert_eq!(snapshot(&e), before);
            assert_eq!(code(&e, &attempt), CAPACITY_REFUSED);
        } else {
            assert_ne!(
                snapshot(&e),
                before,
                "the successful native COMMIT survives reply failure"
            );
            assert_eq!(code(&e, &attempt), wire::COMMIT_APPLIED);
        }
    }
}

#[test]
fn native_capacity_bound_candidate_keys_refuse_without_effects() {
    for shape in 0..4 {
        let e = engine();
        let before = snapshot(&e);
        bounded(&e);
        let large = vec![b'k'; LENGTH as usize + 1];
        let mut attempt = candidate(1, 1, vec![put(b"small", b"value")]);
        match shape {
            0 => attempt.fences.push(absent(&large)),
            1 => attempt.predicates.push(absent(&large)),
            2 => attempt.mutations.push(Mutation::Delete(NS, large)),
            3 => attempt
                .mutations
                .push(Mutation::Range(NS, large, LENGTH as u64 + 1)),
            _ => unreachable!(),
        }
        assert_eq!(code(&e, &attempt), CAPACITY_REFUSED);
        assert_eq!(snapshot(&e), before, "candidate shape {shape}");
        assert!(e.connection().is_autocommit());
    }
}
