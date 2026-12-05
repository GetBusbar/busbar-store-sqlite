// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROM-8b7f66b375f8c993: durable governance state (keys, budgets, usage) in a single local SQLite file. The store is
//! neutral: core names each kind of record by its own namespace, so the three kinds below are three namespaces. Each
//! is written through one engine on a file, the engine is dropped (the process ends), and the same file is reopened.

use super::*;

const KEYS_NS: [u8; 16] = [0x21; 16];
const BUDGETS_NS: [u8; 16] = [0x22; 16];
const USAGE_NS: [u8; 16] = [0x23; 16];

fn read_one(e: &Engine, ns: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
    read_at(e, ns, &[key], unguarded())
        .expect("unguarded")
        .remove(0)
}

fn usage(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

fn assert_all_three(e: &Engine, counter: u64) {
    assert_eq!(
        read_one(e, KEYS_NS, b"vk-1"),
        Some(b"virtual key record".to_vec())
    );
    assert_eq!(
        read_one(e, BUDGETS_NS, b"vk-1"),
        Some(b"budget 500".to_vec())
    );
    assert_eq!(read_one(e, USAGE_NS, b"vk-1"), Some(usage(counter)));
}

#[test]
fn promise_sqlite_durable_keys_budgets_and_usage__all_three_survive_a_restart_on_the_same_file() {
    let scratch = Scratch::new("rc1-durable");
    let settings = scratch.settings();
    {
        let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("creates");
        let c = candidate(
            1,
            1,
            vec![
                Mutation::Put(KEYS_NS, b"vk-1".to_vec(), b"virtual key record".to_vec()),
                Mutation::Put(BUDGETS_NS, b"vk-1".to_vec(), b"budget 500".to_vec()),
                Mutation::Put(USAGE_NS, b"vk-1".to_vec(), usage(7)),
            ],
        );
        assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
        assert_all_three(&e, 7);
        assert_eq!(e.info_rec().durability, wire::DUR_LOCAL);
    }
    // The process ended; a new engine opens the same file (its own mint would answer other identities).
    let mut other = || Ok([0xAA; 16]);
    let e = Engine::open(&settings, usize::MAX, &mut other).expect("reopens");
    assert_all_three(&e, 7);
}

#[test]
fn promise_sqlite_durable_keys_budgets_and_usage__a_usage_counter_updated_after_a_restart_survives_the_next_one(
) {
    let scratch = Scratch::new("rc1-durable-update");
    let settings = scratch.settings();
    {
        let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("creates");
        let c = candidate(
            1,
            1,
            vec![
                Mutation::Put(KEYS_NS, b"vk-1".to_vec(), b"virtual key record".to_vec()),
                Mutation::Put(BUDGETS_NS, b"vk-1".to_vec(), b"budget 500".to_vec()),
                Mutation::Put(USAGE_NS, b"vk-1".to_vec(), usage(7)),
            ],
        );
        assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    }
    {
        let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("reopens");
        let mut bump = candidate(
            2,
            2,
            vec![Mutation::Put(USAGE_NS, b"vk-1".to_vec(), usage(8))],
        );
        bump.predicates = vec![(USAGE_NS, b"vk-1".to_vec(), Some(usage(7)))];
        assert_eq!(code(&e, &bump), wire::COMMIT_APPLIED);
    }
    let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("reopens again");
    assert_all_three(&e, 8);
}

#[test]
fn promise_sqlite_durable_keys_budgets_and_usage__the_state_lives_in_a_single_local_file() {
    let scratch = Scratch::new("rc1-single-file");
    let settings = scratch.settings();
    {
        let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("creates");
        let c = candidate(
            1,
            1,
            vec![
                Mutation::Put(KEYS_NS, b"vk-1".to_vec(), b"virtual key record".to_vec()),
                Mutation::Put(BUDGETS_NS, b"vk-1".to_vec(), b"budget 500".to_vec()),
                Mutation::Put(USAGE_NS, b"vk-1".to_vec(), usage(7)),
            ],
        );
        assert_eq!(code(&e, &c), wire::COMMIT_APPLIED);
    }
    // Everything the store keeps is in native.db (and SQLite's own -wal/-shm/-journal companions of that one file).
    let mut names = vec![];
    for entry in std::fs::read_dir(&scratch.0).expect("the scratch directory") {
        names.push(
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned(),
        );
    }
    assert!(names.iter().any(|n| n == "native.db"), "{names:?}");
    assert!(
        names.iter().all(|n| n.starts_with("native.db")),
        "state is kept in one database file and nowhere else: {names:?}"
    );
    // The same file, reopened, still holds all three kinds.
    let e = Engine::open(&settings, usize::MAX, &mut identities()).expect("reopens");
    assert_all_three(&e, 7);
}
