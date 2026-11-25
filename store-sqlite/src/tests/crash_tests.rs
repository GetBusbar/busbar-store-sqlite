// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17's crash case (`conformance::interrupted_commit_is_all_or_nothing`, designer M17-ATOMIC-FACT binding 1)
//! through this store's native subject: the admitted store over a file of its own, opened through core's real
//! store adapter, with the engine's own cut armed for the next commit. `FB_ATOMIC_COMMIT` is stated only because
//! this case is green.
//!
//! A cut stops `Engine::commit` inside its one BEGIN IMMEDIATE transaction after that many of its native writes
//! (the slot row, each mutation, each generation, then COMMIT itself), and the transaction is left uncommitted, as a
//! killed process leaves it: SQLite keeps none of it. A cut after COMMIT loses only the answer.

use std::path::PathBuf;

use busbar_plugin_test::store::conformance::{self as sdk, Subject};
use busbar_plugin_test::store::{PersistenceBackend, StoreCase, StoreHandle, StoreHarness};
use busbar_plugin_test::FakeNeeds;

/// The opened store as the crash case's subject.
struct Native(StoreHandle);

impl Subject for Native {
    fn backend(&self) -> &dyn PersistenceBackend {
        &*self.0.backend
    }
    fn slot_rows(&self, _writer: [u8; 16]) -> usize {
        unreachable!("the crash case counts no slot rows")
    }
    fn counts_slot_rows(&self) -> bool {
        false
    }
    fn jump_clock(&self, _seconds: u64) -> bool {
        false
    }
    /// Arms the engine's own cut for this dataset's next commit; the same instance then serves the file the cut
    /// left, as a restarted process would open it.
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        crate::engine::cut::arm(self.0.backend.info().dataset.0, writes);
        true
    }
}

/// A scratch directory under the system temp directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("busbar-sqlite-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The case's commit puts every `c/` key and the marker in one namespace: its native writes are the slot row, those
/// puts, the namespace's generation and COMMIT. Every cut from 0 to all of them is tried (the last loses only the
/// answer), then the commit that runs whole: one more than the cut points.
#[test]
fn a_commit_cut_after_any_native_write_leaves_all_of_it_or_none() {
    let scratch = Scratch::new();
    let config = serde_json::to_vec(&serde_json::json!({ "db_path": scratch.0.join("crash.db") }))
        .expect("a bag");
    let host =
        StoreHarness::admit(&crate::PLUGIN, FakeNeeds::new()).expect("the store image admits");
    let subject = Native(
        host.open(&StoreCase::new("native-crash", config))
            .expect("the store opens"),
    );
    let cuts = host.block_on(sdk::interrupted_commit_is_all_or_nothing(&subject));
    let writes = 1 + (sdk::ATOMIC_KEYS + 1) + 1 + 1;
    assert_eq!(
        cuts,
        writes + 2,
        "the crash case cut the commit after each of its {writes} native writes, then let it finish"
    );
}
