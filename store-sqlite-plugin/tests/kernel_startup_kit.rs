// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual SQLite store:
//! Startup conformance from the pinned core, run against this store through its linked door.
use busbar_contract::persistence::PersistenceBackend;
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{
    load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
};
use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn limits() -> Limits {
    Limits {
        descriptor_bytes: 1 << 20,
        output_items: 1024,
        output_bytes: 1 << 20,
        decode_bytes: 1 << 20,
    }
}

/// A new handle on `settings`, as another process sharing the database file would open it.
async fn open(settings: &[u8]) -> Arc<dyn PersistenceBackend> {
    let dispatcher = Arc::new(Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    ));
    let bind = Bind {
        instance: Arc::from("sqlite-kernel-startup-kit"),
        max_inflight_cap: 64,
        sink: Arc::new(NoSink),
        dispatcher: dispatcher.adopter(),
        conns: ConnTable::Probe,
    };
    let row = LinkedRow::of_kind::<StoreV4>(
        busbar_store_sqlite::door as busbar_contract::abi::mechanism::door::DoorFn,
    )
    .expect("the linked SQLite door states its kind");
    let plugin = load_linked::<StoreV4>(&row, bind).expect("the linked SQLite door loads");
    Arc::new(
        LoadedPersistence::open(plugin, dispatcher, settings, limits())
            .await
            .expect("the SQLite store opens its database file"),
    )
}

/// One case's database file in its own directory, removed with the dataset. The first handle is
/// kept open for the case so the dataset's ids persist; it closes before the directory goes.
struct Dataset {
    directory: PathBuf,
    settings: Vec<u8>,
    first: Option<Arc<dyn PersistenceBackend>>,
}

impl Drop for Dataset {
    fn drop(&mut self) {
        drop(self.first.take());
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Every case gets a new database file; every handle is a new store instance on that file.
struct Sqlite;

#[async_trait::async_trait]
impl Fixture for Sqlite {
    type Dataset = Dataset;
    async fn fresh(&self) -> Dataset {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "sqlite-kernel-startup-kit-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).expect("create the case's database directory");
        let settings =
            serde_json::to_vec(&serde_json::json!({ "db_path": directory.join("kit.db") }))
                .expect("SQLite settings encode");
        let first = open(&settings).await;
        Dataset {
            directory,
            settings,
            first: Some(first),
        }
    }
    async fn open(&self, dataset: &Dataset) -> Arc<dyn PersistenceBackend> {
        open(&dataset.settings).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_startup_kit() {
    store_kit::run(&Sqlite).await
}
