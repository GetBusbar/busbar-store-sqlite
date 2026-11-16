// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SQLite store over the IF §14 conformance suites (`busbar-plugin-test`): the store suite runs the generic
//! cases and the kind's contract cases (C-STORE-COMMIT, STORE-TRANSACTIONS §8 item 18; C-STORE-INFO; C-STORE-LANE's
//! plugin arm, because `F_BLOCKING_FILE` is declared; C-ALIAS for the `sqlite` and `busbar-store-sqlite-plugin`
//! words) against this plugin's own static (linked) and, when CI sets `BUSBAR_PLUGIN_CDYLIB` to the release cdylib
//! it built in its own step, that image through admit. `suites::migrate` holds the round-31 shape: an older bag
//! converts on `open` and states its canonical form back, the canonical form is a fixed point, a bad bag is refused
//! as config, and a 1.5.5 file is converted in place by `open` itself.

use std::path::{Path, PathBuf};

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_sqlite_plugin::PLUGIN;

/// A scratch directory under the system temp directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-sqlite-plugin-{case}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("native.db")
    }
    /// A file per suite instance: suites::store opens every case on its own instance and needs an empty dataset
    /// on each open, so a file-backed config names the literal `{instance}` token, which the suite replaces.
    fn per_instance(&self) -> PathBuf {
        self.0.join("{instance}.db")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bag(extra: serde_json::Value, path: &Path) -> Vec<u8> {
    let mut value = serde_json::json!({ "db_path": path });
    if let (Some(into), serde_json::Value::Object(from)) = (value.as_object_mut(), extra) {
        into.extend(from);
    }
    serde_json::to_vec(&value).expect("a bag")
}

#[test]
fn the_store_suite_holds_for_this_plugin() {
    let scratch = Scratch::new("suite");
    suites::store(
        &PLUGIN,
        &bag(serde_json::json!({}), &scratch.per_instance()),
        FakeNeeds::new(),
    );
}

#[test]
fn the_store_suite_holds_with_an_input_budget_and_a_short_busy_timeout() {
    let scratch = Scratch::new("budget");
    suites::store(
        &PLUGIN,
        &bag(
            serde_json::json!({"input_budget_bytes": 1_048_576, "busy_timeout_ms": 250}),
            &scratch.per_instance(),
        ),
        FakeNeeds::new(),
    );
}

#[test]
fn the_store_suite_holds_over_an_in_memory_file() {
    suites::store(&PLUGIN, br#"{"db_path":":memory:"}"#, FakeNeeds::new());
}

#[test]
fn a_current_bag_is_canonical_and_a_fixed_point() {
    let scratch = Scratch::new("canonical");
    suites::migrate(
        &PLUGIN,
        &bag(serde_json::json!({"busy_timeout_ms": 5000}), &scratch.db()),
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_1_5_5_bag_drops_what_1_5_5_never_read_and_clamps_the_busy_timeout() {
    let scratch = Scratch::new("bag");
    let path = scratch.db();
    let expected = serde_json::to_vec(&serde_json::json!({
        "busy_timeout_ms": 25_000,
        "db_path": path,
    }))
    .expect("a bag");
    suites::migrate(
        &PLUGIN,
        &bag(
            serde_json::json!({"busy_timeout_ms": 2_147_483_647u64, "license_key": {"env": "OBSOLETE"}}),
            &path,
        ),
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(&expected),
            core_cfg: &[],
        },
    );
}

#[test]
fn a_bad_bag_is_refused_as_config() {
    suites::migrate(
        &PLUGIN,
        br#"{"db_path":" "}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
    suites::migrate(
        &PLUGIN,
        br#"{"input_budget_bytes":0}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

/// MIGRATE-ON-BOOT §5 through the plugin: `open` converts the recorded 1.5.5 capture in place (its rows in IMPORT,
/// its tables kept as `busbar155_*`) and leaves the stub that fails 1.5.5's own open.
#[test]
fn open_converts_a_1_5_5_file_in_place_and_poisons_the_old_open() {
    let scratch = Scratch::new("migrate");
    let path = scratch.db();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../store-sqlite/tests/fixtures/1.5.5/governance.db"),
        &path,
    )
    .expect("the 1.5.5 capture");
    suites::migrate(
        &PLUGIN,
        &bag(serde_json::json!({}), &path),
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
    let old = rusqlite::Connection::open(&path).expect("the converted file");
    let names: Vec<String> = old
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for name in [
        "busbar155_audit_log",
        "busbar155_keys",
        "busbar155_store_revision",
        "busbar155_usage_windows",
        "meta",
        "records",
        "slots",
        "store_revision",
    ] {
        assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
    }
    let imported: i64 = old
        .query_row(
            "SELECT count(*) FROM records WHERE namespace=?1",
            [&busbar_plugin_abi::store::IMPORT_NS[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(imported > 1, "SUMMARY and the 1.5.5 rows");
    assert!(
        old.execute(
            "INSERT INTO store_revision(id,revision) VALUES(0,0) ON CONFLICT(id) DO NOTHING",
            []
        )
        .is_err(),
        "1.5.5's own open fails at the stub"
    );
}
