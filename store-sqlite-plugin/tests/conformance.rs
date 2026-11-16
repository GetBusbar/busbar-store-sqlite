// SPDX-License-Identifier: Apache-2.0
//! Linked and dropped native persistence doors use the same physical schema.
use busbar_contract::persistence::{
    Address, DatasetId, Failure, PersistenceBackend, Read, ReadResult,
};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{
    load_dropped, load_linked, rendering_of_library, Bind, ConnTable, DispatchConfig, Dispatcher,
    LinkedRow, NoSink, Plugin,
};
use busbar_plugin_loader::store_v4::Limits;
use busbar_plugin_test::{Host, Image};
use std::path::PathBuf;
use std::sync::Arc;

/// The store as the facade loads it: its linked door, or the built cdylib stating what the linked
/// door states (`Image::cdylib` finds it through `BUSBAR_PLUGIN_CDYLIB` or the profile directory).
fn image(dropped: bool) -> Image<StoreV4> {
    if dropped {
        Image::cdylib("busbar_store_sqlite_plugin", busbar_store_sqlite::door)
    } else {
        Image::linked(busbar_store_sqlite::door)
    }
}
fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

// The loader-level loading below (`cdylib`, `plugin`, `limits`) serves only the bootstrap test, which
// stays off the facade until it can open a store as a `LoadedPrepared` (no such SDK row yet).
fn cdylib() -> PathBuf {
    let path = std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join(busbar_plugin_loader::plugin_library_filename(
                    "busbar_store_sqlite_plugin",
                ))
        });
    assert!(
        path.is_absolute() && path.is_file(),
        "build the SQLite cdylib first: {}",
        path.display()
    );
    path
}
fn plugin(dropped: bool, dispatcher: &Arc<Dispatcher>) -> Plugin<StoreV4> {
    let bind = Bind {
        instance: Arc::from("sqlite-native-conformance"),
        max_inflight_cap: 64,
        sink: Arc::new(NoSink),
        dispatcher: dispatcher.adopter(),
        conns: ConnTable::Probe,
    };
    if dropped {
        let path = cdylib();
        let stated = rendering_of_library(&path).unwrap().unwrap();
        load_dropped::<StoreV4>(&path, &stated, bind).unwrap()
    } else {
        let row = LinkedRow::of_kind::<StoreV4>(
            busbar_store_sqlite::door as busbar_contract::abi::mechanism::door::DoorFn,
        )
        .unwrap();
        load_linked::<StoreV4>(&row, bind).unwrap()
    }
}
fn limits() -> Limits {
    Limits {
        descriptor_bytes: 1 << 20,
        output_items: 1024,
        output_bytes: 1 << 20,
        decode_bytes: 1 << 20,
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sqlite-native-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn exercise(dropped: bool) {
    let scratch = Scratch::new();
    let path = scratch.0.join("native.db");
    let settings = serde_json::to_vec(&serde_json::json!({ "db_path": path })).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut dataset = None;
        for _ in 0..2 {
            let backend = host().store(image(dropped), "sqlite-native-conformance", &settings).await.unwrap();
            let info = backend.info();
            if let Some(previous) = dataset { assert_eq!(info.dataset, previous); }
            dataset = Some(info.dataset);
            assert_ne!(info.dataset, DatasetId([0; 16]));
            backend.clock(info.dataset).await.unwrap();
            let answer = backend.read(Arc::new(Read {
                dataset: info.dataset,
                addresses: vec![Address { namespace: [9; 16], key: b"absent".to_vec() }],
                time: None,
            })).await.unwrap();
            assert!(matches!(answer, ReadResult::Values { values, .. } if values.len() == 1 && values[0].is_none()));
            assert!(matches!(backend.clock(DatasetId([0;16])).await, Err(Failure::Refused)));
            drop(backend);
        }
    });
    // The only non-primitive relation is an empty native old-startup barrier.
    let conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let names = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(names, ["meta", "records", "slots", "store_revision"]);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM store_revision", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(conn.query_row("SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND name GLOB '__busbar_freeze_*'",[],|r|r.get::<_,i64>(0)).unwrap(),3);
}
#[test]
fn linked_native_door_reopens_same_dataset() {
    exercise(false);
}
#[test]
fn dropped_native_door_reopens_same_dataset() {
    exercise(true);
}

/// MIGRATE-ON-BOOT §5 through the real loader, linked and dropped: the store's open migrates the
/// 1.5.5 capture in place (its rows in IMPORT, its tables kept as `busbar155_*`) and leaves the
/// stub that fails 1.5.5's own open; a 1.5.5 store holding recoverable credentials, opened by a
/// host that admits no sealing, is refused with the file byte-identical.
#[test]
fn linked_and_dropped_open_migrates_155_in_place_and_poisons_the_old_open() {
    for dropped in [false, true] {
        let scratch = Scratch::new();
        let path = scratch.0.join("source.db");
        std::fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../store-sqlite/tests/fixtures/1.5.5/governance.db"),
            &path,
        )
        .unwrap();
        let refused = scratch.0.join("recoverable.db");
        std::fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../store-sqlite/tests/fixtures/v6-release-1.0.6.db"),
            &refused,
        )
        .unwrap();
        let original = std::fs::read(&refused).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let settings = serde_json::to_vec(&serde_json::json!({ "db_path": path })).unwrap();
            let dispatcher = Arc::new(Dispatcher::new(
                DispatchConfig::default(),
                busbar_contract::services::test_caller_binding(),
            ));
            let backend = LoadedPersistence::open(
                plugin(dropped, &dispatcher),
                dispatcher,
                &settings,
                limits(),
            )
            .await
            .unwrap();
            let info = backend.info();
            assert_ne!(info.dataset, DatasetId([0; 16]));
            backend.clock(info.dataset).await.unwrap();
            drop(backend);

            let settings = serde_json::to_vec(&serde_json::json!({ "db_path": refused })).unwrap();
            let dispatcher = Arc::new(Dispatcher::new(
                DispatchConfig::default(),
                busbar_contract::services::test_caller_binding(),
            ));
            assert!(LoadedPersistence::open(
                plugin(dropped, &dispatcher),
                dispatcher,
                &settings,
                limits()
            )
            .await
            .is_err());
        });
        assert_eq!(std::fs::read(&refused).unwrap(), original);
        let old = rusqlite::Connection::open(&path).unwrap();
        let names = old
            .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            names,
            [
                "busbar155_audit_log",
                "busbar155_credentials",
                "busbar155_denylist",
                "busbar155_keys",
                "busbar155_store_meta",
                "busbar155_store_revision",
                "busbar155_usage_metering",
                "busbar155_usage_windows",
                "meta",
                "records",
                "slots",
                "store_revision",
            ]
        );
        let imported: i64 = old
            .query_row(
                "SELECT count(*) FROM records WHERE namespace=?1",
                [&busbar_contract::persistence::control::IMPORT_NAMESPACE.0[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert!(imported > 1, "SUMMARY and the 1.5.5 rows");
        assert!(old
            .execute(
                "INSERT INTO store_revision(id,revision) VALUES(0,0) ON CONFLICT(id) DO NOTHING",
                []
            )
            .is_err());
    }
}
