// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked SQLite store,
//! loaded through the plugin loader as core loads it.
//!
//! The growth case makes `EXACT_COMMITS` (10 000) slotted commits over `PEAK` slots and asserts
//! the writer holds at most `PEAK` slot rows: one row per commit would show as thousands more.
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{
    load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
};
use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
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
        let dispatcher = Arc::new(Dispatcher::new(
            DispatchConfig::default(),
            busbar_contract::services::test_caller_binding(),
        ));
        let row = LinkedRow::of_kind::<StoreV4>(
            busbar_store_sqlite::door as busbar_contract::abi::mechanism::door::DoorFn,
        )
        .unwrap();
        let plugin = load_linked::<StoreV4>(
            &row,
            Bind {
                instance: Arc::from("sqlite-lr118"),
                max_inflight_cap: 64,
                sink: Arc::new(NoSink),
                dispatcher: dispatcher.adopter(),
                conns: ConnTable::Probe,
            },
        )
        .unwrap();
        let limits = Limits {
            descriptor_bytes: 1 << 20,
            output_items: 1024,
            output_bytes: 1 << 20,
            decode_bytes: 1 << 20,
        };
        let store = LoadedPersistence::open(plugin, dispatcher, &settings, limits)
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
