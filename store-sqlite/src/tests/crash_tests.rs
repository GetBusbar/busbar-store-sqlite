// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Crash-injection atomicity test: cuts a commit after each native write and verifies reopen sees all keys or none.

use super::*;

// Dedicated dataset so global per-dataset cut state cannot collide with parallel tests.
const CRASH_DATASET: [u8; 16] = [0x7C; 16];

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
