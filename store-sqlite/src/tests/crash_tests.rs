// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17's crash case (an interrupted commit is all-or-nothing) over the engine itself, with no host: the engine's own
//! cut is armed for the next commit on a file of its own, and the file is reopened afterwards, as a restarted process
//! would open it. `FB_ATOMIC_COMMIT` is stated only because this case is green.
//!
//! A cut stops `Engine::commit` inside its one BEGIN IMMEDIATE transaction after that many of its native writes
//! (the slot row, each mutation, each generation, then COMMIT itself), and the transaction is left uncommitted, as a
//! killed process leaves it: SQLite keeps none of it. A cut after COMMIT loses only the answer.

use super::*;

/// A dataset no other test commits on: the armed cuts are keyed by dataset and shared by every test thread.
const CRASH_DATASET: [u8; 16] = [0x7C; 16];

/// The keys the case's one commit writes, in one namespace.
const KEYS: [&[u8]; 4] = [b"c/0", b"c/1", b"c/2", b"marker"];

fn value_of(e: &Engine, key: &[u8]) -> Option<Vec<u8>> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: CRASH_DATASET,
            guard: unguarded(),
        },
    )
    .unwrap();
    w.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: NS }, key)
        .unwrap();
    let mut out = Reply::new();
    e.read(w.as_bytes(), &mut out).expect("the read answers");
    let mut recs = Records::new(out.as_bytes());
    recs.next_rec().unwrap().unwrap();
    let (head, tail) = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod_tail::<wire::ValueRec>()
        .unwrap();
    (head.found == 1).then(|| tail.to_vec())
}

fn mint() -> impl FnMut() -> Result<[u8; 16], String> {
    let mut ids = [CRASH_DATASET, ATOMIC, AUTHORITY].into_iter();
    move || ids.next().ok_or("no identity".to_owned())
}

/// The commit's native writes are the slot row, each put, the namespace's generation and COMMIT. Every cut from 0
/// to all of them is tried (the last loses only the answer), then the commit that runs whole: one more than the
/// cut points. After each, the reopened file holds every key or none.
#[test]
fn a_commit_cut_after_any_native_write_leaves_all_of_it_or_none() {
    let scratch = Scratch::new("crash");
    let writes = 1 + KEYS.len() + 1 + 1;
    let mut cuts = 0;
    for at in 0..=writes + 1 {
        let path = scratch.0.join(format!("crash-{at}.db"));
        let settings = settle(
            serde_json::json!({ "db_path": path })
                .to_string()
                .as_bytes(),
        )
        .expect("settings")
        .settings;
        let mut c = candidate(
            1,
            1,
            KEYS.iter()
                .map(|k| Mutation::Put(NS, k.to_vec(), b"v".to_vec()))
                .collect(),
        );
        c.dataset = CRASH_DATASET;
        let e = Engine::open(&settings, usize::MAX, &mut mint()).expect("the store opens");
        crate::engine::cut::arm(CRASH_DATASET, at);
        let cut = try_commit(&e, &c).is_err();
        drop(e);
        if cut {
            cuts += 1;
        }
        let e = Engine::open(&settings, usize::MAX, &mut mint()).expect("the file reopens");
        let held = KEYS.iter().filter(|k| value_of(&e, k).is_some()).count();
        assert!(
            held == 0 || held == KEYS.len(),
            "a cut after {at} writes left {held} of {} keys",
            KEYS.len()
        );
        assert_eq!(
            held == KEYS.len(),
            at >= writes,
            "the commit survives exactly the cuts at or after COMMIT (cut {at})"
        );
    }
    assert_eq!(
        cuts,
        writes + 1,
        "the commit was cut after each of its {writes} native writes and at its answer, then ran whole"
    );
}
