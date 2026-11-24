// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{Engine, Tx, DEFERRED};
use rusqlite::Connection;

#[test]
fn observation_pins_the_deferred_wal_snapshot() {
    let dir = std::env::temp_dir().join(format!("sqlite-observation-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snapshot.db");
    let _ = std::fs::remove_file(&path);
    let mut reader = Connection::open(&path).unwrap();
    reader
        .execute_batch(
            "PRAGMA journal_mode=WAL;
        CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB);
        INSERT INTO meta VALUES('dataset', zeroblob(16));
        CREATE TABLE snapshot_probe(value INTEGER);
        INSERT INTO snapshot_probe VALUES(1);",
        )
        .unwrap();
    let writer = Connection::open(&path).unwrap();
    {
        let tx = Tx::begin(&mut reader, DEFERRED).unwrap();
        Engine::now(&tx).unwrap();
        writer
            .execute("UPDATE snapshot_probe SET value=2", [])
            .unwrap();
        let value: i64 = tx
            .query_row("SELECT value FROM snapshot_probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            value, 1,
            "clock observation must pin the data snapshot before the concurrent commit"
        );
    }
    assert_eq!(
        reader
            .query_row("SELECT value FROM snapshot_probe", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    drop(writer);
    drop(reader);
    std::fs::remove_dir_all(dir).unwrap();
}

/// TIME_NOT_BEFORE is an inclusive lower bound and TIME_BEFORE an exclusive upper bound (the store kind's
/// `TimeGuard`), pinned at the boundary second with a fixed observation.
#[test]
fn the_time_guard_bounds_are_inclusive_below_and_exclusive_above() {
    use busbar_plugin_abi::store as wire;
    let guard = |flags, not_before, before| wire::TimeGuard {
        flags,
        _r: 0,
        not_before,
        before,
    };
    let lower = guard(wire::TIME_NOT_BEFORE, 100, 0);
    assert!(!super::permits(&lower, 99).unwrap());
    assert!(
        super::permits(&lower, 100).unwrap(),
        "not_before itself is admitted"
    );
    let upper = guard(wire::TIME_BEFORE, 0, 100);
    assert!(super::permits(&upper, 99).unwrap());
    assert!(
        !super::permits(&upper, 100).unwrap(),
        "before itself is refused"
    );
    assert!(
        super::permits(&guard(0, 500, 1), 7).unwrap(),
        "zero flags leave both open"
    );
    assert!(
        super::permits(&guard(0x4, 0, 0), 7).is_err(),
        "an unknown flag is malformed"
    );
}
