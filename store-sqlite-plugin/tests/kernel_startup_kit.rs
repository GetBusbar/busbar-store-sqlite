// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual SQLite store:
//! Startup conformance from the pinned core, run against this store through its linked door.
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::records::VirtualKey;
use busbar_kernel::persistence::facade::{CoreStore, Limits as CoreLimits};
use busbar_kernel::persistence::first_start::Binding;
use busbar_kernel::persistence::startup::{Progress, Startup};
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{
    load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
};
use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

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

fn admission_limits() -> CoreLimits {
    CoreLimits {
        pending_operations: 1024,
        conflict_retries: 8,
        scan_items: 128,
        scan_bytes: 1024 * 1024,
    }
}

/// Drive one kernel Startup on `backend` to admission, as the kit's own cases do.
async fn admitted(backend: Arc<dyn PersistenceBackend>, initialize_empty: bool) -> Arc<CoreStore> {
    let mut startup = Startup::new(backend, admission_limits(), initialize_empty)
        .expect("the kernel accepts the store's facts");
    for _ in 0..32 {
        match startup.advance().await {
            Ok(Progress::Admitted) => return startup.store().expect("an admitted store"),
            Ok(Progress::Advanced) => {}
            Ok(Progress::Pending) => tokio::time::sleep(Duration::from_millis(50)).await,
            other => panic!("admission answered {other:?}"),
        }
    }
    panic!("not admitted within 32 steps")
}

/// ADM-04 (ADMIN-API-1.6 §4) stores a key's rotation count and time and its migration origin on
/// the key row. A key the kernel writes through this store reads back whole, from the writing
/// instance and from a second store instance on the same dataset (a restart). A key never
/// rotated is written without the three fields, the exact pre-ADM-04 row shape, and reads back
/// as 0/None/None.
async fn rotated_key_round_trip<F: Fixture>(fixture: &F) {
    let dataset = fixture.fresh().await;
    let first = admitted(fixture.open(&dataset).await, true).await;
    let proof = first
        .first_start()
        .expect("the first writer holds the first start");
    let plan = vec![Binding {
        instance: "kit".into(),
        digest: [7; 32],
    }];
    assert_eq!(proof.freeze(plan).await, Ok(Progress::Advanced));
    assert_eq!(proof.complete("kit").await, Ok(Progress::Advanced));
    assert_eq!(proof.publish().await, Ok(Progress::Advanced));
    let rotated = VirtualKey {
        id: "rotated-twice".into(),
        generation_hash: "binding:rotated-twice:g3".into(),
        name: "rotated twice".into(),
        enabled: true,
        created_at: 1_700_000_000,
        rotated_at: Some(1_700_000_600),
        rotation_count: 2,
        migrated_from: Some("x".into()),
        ..Default::default()
    };
    let never = VirtualKey {
        id: "never-rotated".into(),
        generation_hash: "binding:never-rotated:g1".into(),
        name: "never rotated".into(),
        enabled: true,
        created_at: 1_700_000_000,
        ..Default::default()
    };
    for key in [&rotated, &never] {
        first
            .identity()
            .put_key(key)
            .await
            .expect("the kernel writes the key through the store");
    }
    let second = admitted(fixture.open(&dataset).await, false).await;
    for core in [&first, &second] {
        for key in [&rotated, &never] {
            let read = core
                .identity()
                .get_key(&key.id)
                .await
                .expect("the store answers the read")
                .expect("the key is stored");
            assert_eq!(
                read,
                VirtualKey {
                    revision: read.revision,
                    ..key.clone()
                }
            );
        }
        let read = core
            .identity()
            .get_key(&never.id)
            .await
            .expect("the store answers the read")
            .expect("the key is stored");
        assert_eq!(
            (read.rotation_count, read.rotated_at, read.migrated_from),
            (0, None, None)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotated_key_round_trips_through_the_store() {
    rotated_key_round_trip(&Sqlite).await
}
