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
use busbar_plugin_test::store::{OpenError, StoreCase, StoreHarness};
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

/// The budget is above the commit bound the store declares (`max_out`, 16 MiB: INTERFACE-MOVE row 12b, S5 (a)):
/// core sizes a commit up to that bound, and the suite's M17 `atomic` case commits a candidate that fills it.
#[test]
fn the_store_suite_holds_with_an_input_budget_and_a_short_busy_timeout() {
    let scratch = Scratch::new("budget");
    suites::store(
        &PLUGIN,
        &bag(
            serde_json::json!({"input_budget_bytes": 33_554_432, "busy_timeout_ms": 250}),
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

/// A 1.5.5 bag may carry `license_key` as a secret reference. Core's binder refuses a reference at a position the
/// image does not declare (BUSBAR-9007, a stray secret), so the image declares `/license_key` as a D_SECRET_PATH;
/// the open still drops the key. Core's migration marks that pointer legacy, and a mark off the image's secret
/// paths is refused as config.
#[test]
fn a_license_key_secret_reference_in_a_1_5_5_bag_is_a_declared_secret_path() {
    let scratch = Scratch::new("license-key-path");
    let path = scratch.db();
    let h = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the plugin image is admitted: {refusal:?}"));
    h.mark_legacy("converted", &["/license_key"]);
    let opened = h.open_converting(
        "converted",
        &bag(
            serde_json::json!({"license_key": {"env": "OBSOLETE"}}),
            &path,
        ),
    );
    assert!(opened.is_ok(), "open: {:?}", opened.err());
    drop(opened);
    let settled = h.settled("converted").expect("the open settles");
    let kept: serde_json::Value =
        serde_json::from_slice(settled.config_json.as_slice()).expect("settled JSON");
    assert_eq!(
        kept,
        serde_json::json!({"db_path": path}),
        "license_key is dropped"
    );
}

/// An environment variable no test sets: a `{env: UNSET}` reference to it resolves to nothing.
const UNSET: &str = "BUSBAR_SQLITE_LICENSE_KEY_NEVER_SET";

/// Open `extra` over a fresh file as an unstamped (converting) boot with no secret scripted, so a secret lookup
/// would fail the open; return the settled bag.
fn open_unstamped(case: &str, extra: serde_json::Value) -> (serde_json::Value, PathBuf, Scratch) {
    let scratch = Scratch::new(case);
    let path = scratch.db();
    let h = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the plugin image is admitted: {refusal:?}"));
    let opened = h.open_converting(case, &bag(extra, &path));
    assert!(opened.is_ok(), "{case}: open: {:?}", opened.err());
    drop(opened);
    assert!(h.seen().is_empty(), "{case}: the open made no Need");
    let settled = h.settled(case).expect("the open settles");
    let kept = serde_json::from_slice(settled.config_json.as_slice()).expect("settled JSON");
    (kept, path, scratch)
}

/// 2A-sec option B (LICENSE-KEY-B): an unstamped 1.5.5 bag's `license_key`, a plain string or a reference to an
/// unset variable, opens and is dropped, and no secret is looked up for it.
#[test]
fn an_unstamped_1_5_5_license_key_plain_or_an_unset_env_reference_opens_and_is_dropped() {
    assert!(std::env::var_os(UNSET).is_none(), "{UNSET} is not set");
    for (case, key) in [
        ("license-key-plain", serde_json::json!("plain-1.5.5-key")),
        ("license-key-unset-env", serde_json::json!({ "env": UNSET })),
    ] {
        let (kept, path, _scratch) =
            open_unstamped(case, serde_json::json!({ "license_key": key }));
        assert_eq!(
            kept,
            serde_json::json!({ "db_path": path }),
            "{case}: license_key is dropped"
        );
    }
}

/// 2A-sec option B (LICENSE-KEY-B): `/license_key` is no secret position of this image. A stamped bag binds
/// canonically, and core's binder refuses a plain string at a declared D_SECRET_PATH (BUSBAR-9007 "is not a secret
/// reference"); with no such declaration the plain 1.5.5 key checks, and settle drops it.
#[test]
fn a_canonical_check_of_a_plain_license_key_is_not_refused_as_a_secret_position() {
    let scratch = Scratch::new("license-key-canonical");
    let h = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the plugin image is admitted: {refusal:?}"));
    let checked = h.check(
        "canonical",
        &bag(
            serde_json::json!({"license_key": "plain-1.5.5-key"}),
            &scratch.db(),
        ),
    );
    assert!(
        checked.is_ok(),
        "a plain license_key is no secret reference to refuse: {:?}",
        checked.err()
    );
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an instance input budget below the store's declared `max_out`
/// (16 MiB, the one commit bound core sizes a commit by), REFUSED R_CONFIG naming both numbers.
#[test]
fn open_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new(
        "floor",
        br#"{"db_path":":memory:","input_budget_bytes":16777215}"#.to_vec(),
    );
    let text = match host.open(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "open refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}

/// k1 (designer 1, STORE-ATOMIC-POINTS 21:44): `check` calls the same `budget_floor` `open` does, so `--validate`
/// refuses the budget `open` refuses, REFUSED R_CONFIG naming both numbers.
#[test]
fn check_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new(
        "floor",
        br#"{"db_path":":memory:","input_budget_bytes":16777215}"#.to_vec(),
    );
    let text = match host.check(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "check refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
    let at = StoreCase::new(
        "floor",
        br#"{"db_path":":memory:","input_budget_bytes":16777216}"#.to_vec(),
    );
    assert!(host.check(&at).is_ok(), "check accepts a budget of max_out");
}

/// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): a 1.5.x bag's budget under `max_out` is dropped at settle with its log
/// line, so the upgraded config opens and states the bag back without it.
#[test]
fn a_1_5_5_bags_budget_under_max_out_is_dropped_and_the_bag_opens() {
    let scratch = Scratch::new("upgraded-budget");
    let path = scratch.db();
    let expected = serde_json::to_vec(&serde_json::json!({ "db_path": path })).expect("a bag");
    suites::migrate(
        &PLUGIN,
        &bag(
            serde_json::json!({"license_key": {"env": "OBSOLETE"}, "input_budget_bytes": 4096}),
            &path,
        ),
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(&expected),
            core_cfg: &[],
        },
    );
}
