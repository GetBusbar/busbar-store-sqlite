// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exercise the actual linked and dropped cold migration entries, without opening a store.

use busbar_contract::abi::sdk::migrate::{Migrated, MigrationAnswer};
use busbar_plugin_loader::dispatch::{load::raw, migrate};
use serde_json::{json, Value};
use std::path::PathBuf;

fn cdylib() -> PathBuf {
    if let Some(path) = std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        let path = PathBuf::from(path);
        assert!(
            path.is_absolute() && path.is_file(),
            "missing SQLite cdylib"
        );
        return path;
    }
    let exe = std::env::current_exe().unwrap();
    let profile = exe.parent().and_then(|dir| dir.parent()).unwrap();
    let path = profile.join(busbar_plugin_loader::plugin_library_filename(
        "busbar_store_sqlite_plugin",
    ));
    assert!(
        path.is_file(),
        "build busbar-store-sqlite-plugin --lib first"
    );
    path
}

fn assert_migration(migrate: impl Fn(&Value) -> MigrationAnswer, tag: &str) {
    let root = std::env::temp_dir().join(format!(
        "sqlite-settings-migration-{}-{tag}",
        std::process::id()
    ));
    assert!(!root.exists(), "migration fixture must start absent");
    let path = root.join("missing-parent/database.db");
    let settings = json!({
        "db_path": path,
        "busy_timeout_ms": 731,
        "license_key": {"env": "SQLITE_OBSOLETE_LICENSE_SENTINEL"}
    });
    let expected = json!({"db_path": path, "busy_timeout_ms": 731});
    let answer = migrate(&settings);
    assert_eq!(
        answer,
        Migrated::new(
            expected.clone(),
            vec!["Removed obsolete license_key; SQLite does not use this setting.".into()],
            Vec::new()
        )
        .into()
    );
    assert_eq!(
        answer.report,
        ["Removed obsolete license_key; SQLite does not use this setting."]
    );
    assert!(answer.needs.is_empty());
    assert!(!root.exists(), "cold migration must not open a database");
    let again = migrate(&expected);
    assert_eq!(again, Migrated::unchanged(expected).into());

    // The bag rule (MIGRATE-ON-BOOT §A5 settings): the new bag keeps exactly the keys and values
    // 1.5.5 used. A reference survives exactly (resolution runs later); every other key, and a
    // `busy_timeout_ms` 1.5.5 did not read as a number, is dropped with one report line each.
    let settings = json!({"db_path": {"env": "SQLITE_DB_SENTINEL"},
        "busy_timeout_ms": null, "future": [1, {"nested": true}], "license_key": null});
    let expected = json!({"db_path": {"env": "SQLITE_DB_SENTINEL"}});
    let answer = migrate(&settings);
    assert_eq!(
        answer,
        Migrated::new(expected, answer.report.clone(), answer.needs.clone()).into()
    );
    assert_eq!(answer.report.len(), 3, "{:?}", answer.report);
    for key in ["busy_timeout_ms", "future", "license_key"] {
        assert_eq!(
            answer.report.iter().filter(|l| l.contains(key)).count(),
            1,
            "{key}"
        );
    }
    assert!(answer.report.iter().all(|l| !l.contains("SENTINEL")));
    assert!(answer.needs.is_empty());
    for unchanged in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"busy_timeout_ms": 0}),
    ] {
        assert_eq!(migrate(&unchanged), Migrated::unchanged(unchanged).into());
    }
}

#[test]
fn linked_migration_removes_ignored_retired_key_before_resolution_without_open() {
    assert_migration(
        |settings| {
            migrate::migrate_door(raw(busbar_store_sqlite::door), settings, "1.5.5")
                .unwrap()
                .expect("SQLite declares its migration")
        },
        "linked",
    );
}

#[test]
fn dropped_migration_removes_ignored_retired_key_before_resolution_without_open() {
    let bytes = std::fs::read(cdylib()).unwrap();
    assert_migration(
        |settings| {
            migrate::migrate_library(&bytes, "busbar-store-sqlite", settings, "1.5.5")
                .unwrap()
                .expect("SQLite declares its migration")
        },
        "dropped",
    );
}
