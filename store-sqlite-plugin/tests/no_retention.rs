// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked SQLite store,
//! loaded through the plugin test facade's host (the loader's own admit and dispatcher, as core
//! loads it).
//!
//! The growth case makes `EXACT_COMMITS` (10 000) slotted commits over `PEAK` slots and asserts
//! the writer holds at most `PEAK` slot rows: one row per commit would show as thousands more.
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use busbar_plugin_test::{Host, Image};
use std::path::PathBuf;
use std::sync::Arc;

struct Sqlite {
    dir: PathBuf,
    db: PathBuf,
    store: Arc<dyn PersistenceBackend>,
}

impl Sqlite {
    async fn fresh(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sqlite-lr118-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("native.db");
        let settings = serde_json::to_vec(&serde_json::json!({ "db_path": db })).unwrap();
        let store = Host::new(busbar_contract::services::test_caller_binding())
            .store(
                Image::linked(busbar_store_sqlite::door),
                "sqlite-lr118",
                &settings,
            )
            .await
            .unwrap();
        Self {
            dir,
            db,
            store: Arc::new(store),
        }
    }
}

impl Drop for Sqlite {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Subject for Sqlite {
    fn backend(&self) -> &dyn PersistenceBackend {
        self.store.as_ref()
    }
    /// The writer's slot rows, read by an independent read-only connection.
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        let conn = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM slots WHERE writer = ?1",
                [writer.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        usize::try_from(n).unwrap()
    }
    /// This store's code reads no host clock; SQLite's `unixepoch()` is the engine's own clock
    /// and out of a test's reach.
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

const EXACT_COMMITS: usize = 10_000;
const PEAK: u32 = 8;

fn block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn sqlite_store_slot_rows_do_not_grow_over_commits() {
    block(async {
        conformance::no_growth(&Sqlite::fresh("growth").await, EXACT_COMMITS, PEAK).await;
    });
}

#[test]
fn sqlite_store_clean_exit_leaves_no_rows_and_a_crash_keeps_its_peak() {
    block(async {
        conformance::clean_exit_and_crash(&Sqlite::fresh("exit").await).await;
    });
}
