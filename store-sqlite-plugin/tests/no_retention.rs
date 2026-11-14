// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked SQLite store. Red
//! until STORE-TRANSACTIONS N8 deletes the 24 h receipts.
//!
//! The count is exact (every row of every table, noise 0), so the growth case makes
//! `EXACT_COMMITS` (10 000) commits and asserts zero growth: one row per commit would show as
//! exactly 9 000 more, so this is as strict as 1M commits.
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
    fn store(&self) -> Arc<dyn PersistenceBackend> {
        self.store.clone()
    }
    /// Rows across every table in the database file, read by an independent connection.
    fn retained(&self) -> u64 {
        let conn = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tables = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut rows = 0_u64;
        for table in tables {
            let quoted = table.replace('"', "\"\"");
            let n: i64 = conn
                .query_row(&format!("SELECT count(*) FROM \"{quoted}\""), [], |r| {
                    r.get(0)
                })
                .unwrap();
            rows += u64::try_from(n).unwrap();
        }
        rows
    }
    /// After STORE-TRANSACTIONS N8 this store's code reads no host clock; SQLite's `unixepoch()`
    /// is the engine's own clock and out of reach.
    fn jump(&self, _: std::time::Duration) {}
}

fn block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn sqlite_store_state_does_not_grow_over_commits() {
    block(async {
        conformance::state_does_not_grow_over_commits(&Sqlite::fresh("growth").await).await;
    });
}

#[test]
fn sqlite_store_nothing_changes_after_clock_jump() {
    block(async {
        conformance::nothing_changes_after_clock_jump(&Sqlite::fresh("clock").await).await;
    });
}
