// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings bag rule (`settle`, what `open` and `check` run) and the D_SCHEMA that must cover every shape it
//! accepts (IF §7.2 round 31: an older bag included).

use crate::door::SETTINGS_SCHEMA;
use crate::settings::{budget_floor, settle, Settled, MAX_BUSY_MS};

fn canonical(settled: &Settled) -> serde_json::Value {
    serde_json::from_slice(settled.canonical.as_ref().expect("a converted bag")).expect("JSON")
}

#[test]
fn settings_keep_what_155_used_and_drop_every_other_key_with_one_line_each() {
    let bag = br#"{"db_path":"x.db","busy_timeout_ms":731,"retired_key":{"env":"SQLITE_RETIRED_SENTINEL"},"input_budget_bytes":33554432,"future":[1,{"nested":true}]}"#;
    let settled = settle(bag).expect("a 1.5.5 bag converts");
    assert_eq!(
        canonical(&settled),
        serde_json::json!({"db_path": "x.db", "busy_timeout_ms": 731, "input_budget_bytes": 33554432})
    );
    assert_eq!(settled.budget, 33554432);
    assert_eq!(settled.lines.len(), 2, "{:?}", settled.lines);
    for key in ["retired_key", "future"] {
        assert_eq!(
            settled.lines.iter().filter(|l| l.contains(key)).count(),
            1,
            "one line names `{key}`: {:?}",
            settled.lines
        );
    }
    assert!(settled.lines.iter().all(|l| !l.contains("SENTINEL")));
    // The converted bag converts to itself, with nothing to report.
    let again = settle(&serde_json::to_vec(&canonical(&settled)).unwrap()).expect("accepted");
    assert_eq!(again.canonical, None);
    assert!(again.lines.is_empty());
}

#[test]
fn busy_timeout_follows_the_typed_reading_and_clamps_at_the_store_maximum() {
    // C2 (v)'s corpus as `busy_timeout_ms`: kept exactly when the typed reading is a u64 (v1.0.6 `lib.rs:35-72`: an
    // integer >= 0, any size), clamped to MAX_BUSY_MS with one report line; anything else is dropped with one line
    // (1.5.5 used its default).
    for (token, kept) in [
        ("5000", Some("5000")),
        ("0", Some("0")),
        ("25000", Some("25000")),
        ("25001", Some("25000")),
        ("2147483648", Some("25000")),
        ("18446744073709551615", Some("25000")),
        ("-1", None),
        ("-0", None),
        ("5000.0", None),
        ("5e3", None),
        ("\"5000\"", None),
    ] {
        let bytes = format!(r#"{{"db_path":"x.db","busy_timeout_ms":{token}}}"#);
        let settled = settle(bytes.as_bytes()).expect("converts");
        let expected = match kept {
            Some(n) => format!(r#"{{"db_path":"x.db","busy_timeout_ms":{n}}}"#),
            None => r#"{"db_path":"x.db"}"#.to_owned(),
        };
        // One line when the value is dropped or clamped (kept differs from the token); a value at the ceiling
        // itself (`settle` keeps 0..=MAX_BUSY_MS as written) is canonical and answers none.
        let lines = usize::from(kept.is_none_or(|n| n != token));
        match settled.canonical.as_ref() {
            Some(bag) => {
                let want: serde_json::Value = serde_json::from_str(&expected).unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(bag).unwrap(),
                    want,
                    "busy_timeout_ms = {token}"
                );
            }
            None => assert_eq!(lines, 0, "{token}"),
        }
        assert_eq!(settled.lines.len(), lines, "{token}: {:?}", settled.lines);
        assert!(settled.lines.iter().all(|l| l.contains("busy_timeout_ms")));
        // The timeout open applies is the kept value (or the default when the value is dropped), not only the text.
        let applied = kept.map_or(5000, |n| n.parse::<u64>().expect("a whole number"));
        assert_eq!(settled.settings.busy_timeout_ms, applied, "{token}");
    }
}

#[test]
fn negative_zero_restores_the_default_and_replays_as_a_fixed_point() {
    let settled = settle(br#"{"busy_timeout_ms":-0}"#).expect("old setting converts");
    assert_eq!(settled.settings.busy_timeout_ms, 5000);
    assert_eq!(canonical(&settled), serde_json::json!({}));
    assert_eq!(settled.lines.len(), 1);
    assert!(settled.lines[0].contains("busy_timeout_ms"));

    let again = settle(settled.canonical.as_ref().expect("converted bag")).expect("replay");
    assert_eq!(again.settings, settled.settings);
    assert_eq!(again.canonical, None);
    assert!(again.lines.is_empty());
}

#[test]
fn settings_duplicates_keep_the_last_value_and_reports_remain_sorted() {
    let settled = settle(
        br#"{"z_future":1,"busy_timeout_ms":-0,"db_path":false,"a_future":2,"busy_timeout_ms":731,"db_path":"x.db"}"#,
    )
    .expect("last settings win");
    assert_eq!(settled.settings.db_path, "x.db");
    assert_eq!(settled.settings.busy_timeout_ms, 731);
    assert_eq!(
        canonical(&settled),
        serde_json::json!({"db_path":"x.db", "busy_timeout_ms":731})
    );
    assert_eq!(settled.lines.len(), 2);
    assert!(settled.lines[0].contains("a_future"));
    assert!(settled.lines[1].contains("z_future"));
    assert!(settle(br#"{"db_path":"x.db","db_path":false}"#).is_err());
    let defaults = settle(br#"{"busy_timeout_ms":731,"busy_timeout_ms":null}"#)
        .expect("last null uses the default");
    assert_eq!(defaults.settings.busy_timeout_ms, 5000);
    assert_eq!(defaults.canonical, None);
}

#[test]
fn a_canonical_bag_answers_nothing_and_a_bad_kept_setting_is_refused_as_config() {
    for bag in [
        &b""[..],
        b" \n",
        b"null",
        b"{}",
        br#"{"db_path":":memory:","busy_timeout_ms":null}"#,
        br#"{"input_budget_bytes":4096}"#,
    ] {
        let settled = settle(bag).expect("accepted");
        assert_eq!(settled.canonical, None, "{}", String::from_utf8_lossy(bag));
        assert!(settled.lines.is_empty());
    }
    for bag in [
        &br#"{"db_path":" "}"#[..],
        br#"{"db_path":1}"#,
        br#"{"input_budget_bytes":0}"#,
        br#"{"input_budget_bytes":"1"}"#,
        b"[]",
        b"{",
    ] {
        let fail = settle(bag).expect_err("refused");
        assert_eq!(
            fail.code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "{}",
            String::from_utf8_lossy(bag)
        );
    }
}

#[test]
fn the_schema_and_open_agree_on_every_bag() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("a valid settings schema");
    let cases: &[(&str, bool)] = &[
        (r#"{}"#, true),
        (r#"null"#, true),
        (r#"{"db_path":null,"busy_timeout_ms":null}"#, true),
        (
            r#"{"db_path":":memory:","busy_timeout_ms":0,"input_budget_bytes":16777216}"#,
            true,
        ),
        (r#"{"input_budget_bytes":1024}"#, false),
        (r#"{"input_budget_bytes":16777215}"#, false),
        // u1: a 1.5.x bag's budget under max_out is dropped at settle, so the upgraded bag opens.
        (
            r#"{"retired_key":{"env":"X"},"input_budget_bytes":1024}"#,
            true,
        ),
        (
            r#"{"retired_key":{"env":"X"},"input_budget_bytes":0}"#,
            false,
        ),
        (r#"{"busy_timeout_ms":25000}"#, true),
        (r#"{"db_path":" "}"#, false),
        (r#"{"db_path":1}"#, false),
        // A 1.5.x busy timeout core validates before `open`: a larger one is clamped and a negative one dropped
        // at settle, so the schema accepts both and the upgraded bag boots.
        (r#"{"busy_timeout_ms":-1}"#, true),
        (r#"{"busy_timeout_ms":25001}"#, true),
        (r#"{"db_path":"gov.db","busy_timeout_ms":60000}"#, true),
        (r#"{"busy_timeout_ms":2147483647}"#, true),
        (
            r#"{"busy_timeout_ms":2147483647,"input_budget_bytes":16777215}"#,
            true,
        ),
        (r#"{"busy_timeout_ms":-1,"input_budget_bytes":1}"#, true),
        (r#"{"busy_timeout_ms":"5000"}"#, true),
        (
            r#"{"busy_timeout_ms":"5000","input_budget_bytes":4096}"#,
            true,
        ),
        (r#"{"busy_timeout_ms":5000.5}"#, true),
        (
            r#"{"busy_timeout_ms":5000.5,"input_budget_bytes":4096}"#,
            true,
        ),
        (r#"{"busy_timeout_ms":25001,"input_budget_bytes":0}"#, false),
        (r#"{"busy_timeout_ms":25000,"input_budget_bytes":1}"#, false),
        (r#"{"busy_timeout_ms":0,"input_budget_bytes":1}"#, false),
        (r#"{"busy_timeout_ms":null,"input_budget_bytes":1}"#, false),
        (r#"{"input_budget_bytes":0}"#, false),
        (r#"[]"#, false),
    ];
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        // What `open` runs: settle, then the floor (B1); `check` runs the same (k1).
        let opens = settle(text.as_bytes()).and_then(|s| budget_floor(s.budget));
        assert_eq!(opens.is_ok(), accepted, "open: {text}");
    }
    // A 1.5.x bag with other keys is the shape `open` accepts and the schema also covers (round 31).
    let old: serde_json::Value =
        serde_json::from_str(r#"{"retired_key":{"env":"X"},"other":1}"#).unwrap();
    assert!(validator.is_valid(&old));
    assert!(settle(br#"{"retired_key":{"env":"X"},"other":1}"#).is_ok());
}

#[test]
fn the_busy_timeout_ceiling_stays_under_cores_30_s_store_call_budget() {
    // Core applies one 30 s deadline to store commits and bootstrap (submit_watched); a lock wait that reaches it is a
    // watchdog quarantine, not a plugin answer. The ceiling leaves room for more than one busy wait plus an fsync.
    const {
        assert!(
            MAX_BUSY_MS < 30_000,
            "MAX_BUSY_MS must stay under core's 30 s store-call budget"
        )
    };
}

/// TRANSPORT-SECURITY-POLICY §5 and §8 sqlite P arm: the store is a local file, so `check` declares no
/// endpoint and the store carries no transport rule, loopback test or acceptance key of its own. Core
/// therefore never has a TLS verdict to give for it. The `Endpoints` writer cannot be built outside the ABI
/// crate, so this reads the one source that could state one.
#[test]
fn check_declares_no_endpoint_and_the_store_has_no_transport_rule() {
    let door = include_str!("../door.rs");
    assert!(
        !door.contains("ends.open(") && !door.contains("ends.fetch("),
        "store-sqlite dials nothing, so it declares no ENDPOINT"
    );
    for word in ["loopback", "insecure_transport", "sslmode", "TLS_"] {
        assert!(
            !door.contains(word),
            "the store has no transport rule: {word}"
        );
    }
}

/// `input_budget_bytes` bounds the work one entry does: the door states it as the store's own `admit`, which the SDK's
/// adapter runs on the request size before any decode and before the host hashes a candidate.
#[test]
fn the_door_admits_the_input_budget_as_the_stores_own_admit() {
    let door = include_str!("../door.rs");
    assert!(
        door.contains("fn admit(&self, size: usize)")
            && door.contains("self.engine()?.admit(size)"),
        "the door states the input budget as the store's admit"
    );
}

/// `settle` reads `input_budget_bytes` with `as_u64`, so the schema states the unsigned integer-token profile: a
/// mathematically integral `1e3` or `1024.0` is refused by both, never accepted by the schema and refused at open.
#[test]
fn input_budget_bytes_declares_the_unsigned_integer_token_that_settle_reads() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    assert_eq!(
        schema["x-busbar-settings-profile"], "integer-token-v1",
        "the profile the annotation needs"
    );
    assert_eq!(
        schema["properties"]["input_budget_bytes"]["x-busbar-integer-token"], "unsigned",
        "input_budget_bytes is read as an unsigned integer token"
    );
    assert_eq!(
        schema["if"]["properties"]["busy_timeout_ms"]["x-busbar-integer-token"], "unsigned",
        "the current-bag condition requires an unsigned integer token for busy_timeout_ms so -0, 5.0, 5e3, and legacy strings take the converted-bag path"
    );
    for bag in [
        &br#"{"input_budget_bytes":1e3}"#[..],
        br#"{"input_budget_bytes":1024.0}"#,
    ] {
        assert!(settle(bag).is_err(), "{}", String::from_utf8_lossy(bag));
    }
}

/// The data step's leading word chooses the answer class core acts on at open (retry, refuse, report).
#[test]
fn each_data_step_word_maps_to_its_answer_class() {
    use busbar_plugin_sdk::fail::{failed, refused};
    use busbar_plugin_sdk::types::Status;
    for (text, status, code) in [
        ("LIVE_WRITER: held", Status::REFUSED, refused::R_CONFLICT),
        ("NEWER: format 9", Status::REFUSED, refused::R_VERSION),
        ("UNSUPPORTED: format 1", Status::REFUSED, refused::R_VERSION),
        ("UNKNOWN: foreign", Status::REFUSED, refused::R_VERSION),
        ("CONFIG: gate", Status::REFUSED, refused::R_CONFIG),
        ("VERIFY: R0 table 2", Status::FAILED, failed::F_INTERNAL),
        ("STORE: io", Status::FAILED, failed::F_UNAVAILABLE),
    ] {
        let fail = crate::door::fail_of(text.to_owned());
        assert_eq!((fail.status(), fail.code()), (status, code), "{text}");
        assert_eq!(fail.text(), text, "the text is carried unchanged");
    }
}

/// `check` refuses a db_path spelling `open` refuses (README: the plugin refuses `mode=ro`), so validation and boot
/// agree. `check` needs a host, so this pins the refusal `check` forwards and the source that forwards it.
#[test]
fn check_refuses_the_db_path_spellings_open_refuses() {
    for path in [
        "file:/tmp/busbar-check.db?mode=ro",
        "file:/tmp/busbar-check.db?vfs=unix-none",
        "file:/tmp/busbar-check.db?cache=shared",
        "file:",
        "file:?mode=rwc",
        "missing.db/",
        "missing.db/.",
        "file:missing.db%2F?mode=rwc",
    ] {
        let bag = serde_json::json!({ "db_path": path }).to_string();
        let settings = settle(bag.as_bytes())
            .expect("the bag itself settles")
            .settings;
        for fail in [
            settings.check_location().expect_err("check refuses it"),
            settings.location().err().expect("open refuses it"),
        ] {
            assert_eq!(
                fail.code(),
                busbar_plugin_sdk::fail::refused::R_CONFIG,
                "{path}"
            );
        }
    }
    let door = include_str!("../door.rs");
    let check = &door[door.find("fn check(").expect("check")..];
    let check = &check[..check.find("fn describe(").expect("describe follows")];
    assert!(
        check.contains(".check_location()") && !check.contains(".location()"),
        "check validates the spelling, with no file-system access"
    );
    // A location that cannot be resolved on the validating host is not a check refusal; open reports it.
    let missing = serde_json::json!({ "db_path": "/nonexistent-busbar-dir/x/gov.db" }).to_string();
    let settings = settle(missing.as_bytes()).unwrap().settings;
    assert!(settings.check_location().is_ok());
    assert!(settings.location().is_err(), "open reports it");
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an input budget below the store's declared `max_out` (the one commit
/// bound core sizes a commit by, 16 MiB), R_CONFIG naming both numbers. `max_out` itself opens, and so does the
/// default: no `input_budget_bytes` is no budget (`usize::MAX`), a 1.5.5 bag settles to no budget too.
#[test]
fn a_budget_below_max_out_is_refused_naming_both_numbers_and_the_defaults_open() {
    let max_out = crate::engine::OUT_MAX;
    assert_eq!(max_out, 16 << 20, "the declared max_out");
    let below = budget_floor(max_out - 1);
    assert!(below.is_err(), "a budget one byte under max_out is refused");
    let fail = below.expect_err("asserted above");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
    assert_eq!(
        fail.text(),
        "input_budget_bytes 16777215 is below this store's max_out 16777216: core sizes one commit up to \
         max_out, so a smaller input budget would refuse it; set input_budget_bytes to at least 16777216 or omit it"
    );
    assert!(budget_floor(max_out).is_ok(), "a budget of max_out opens");
    for bag in [
        &b""[..],
        b"null",
        b"{}",
        br#"{"db_path":":memory:"}"#,
        br#"{"busy_timeout_ms":2147483647,"retired_key":{"env":"X"}}"#,
    ] {
        let settled = settle(bag).expect("accepted");
        assert!(
            budget_floor(settled.budget).is_ok(),
            "the default budget opens: {}",
            String::from_utf8_lossy(bag)
        );
    }
}

/// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): a 1.5.x bag's budget under `max_out` is dropped at settle with its log
/// line, so an upgraded config always opens. A bag `settle` converts (a key dropped or a busy timeout clamped) is a
/// 1.5.x bag; its budget at or above `max_out` stays, one under it goes with one line naming the key and both
/// numbers, and the bag settles to no budget. A current bag's budget under `max_out` is not dropped: `open` refuses it.
#[test]
fn a_1_5_x_bags_budget_under_max_out_is_dropped_with_its_line_and_the_bag_opens() {
    let settled = settle(br#"{"db_path":"x.db","retired_key":"x","input_budget_bytes":4096}"#)
        .expect("converts");
    assert_eq!(
        settled.budget,
        usize::MAX,
        "the 1.5.x bag's budget under max_out is dropped"
    );
    assert_eq!(canonical(&settled), serde_json::json!({"db_path": "x.db"}));
    assert_eq!(
        settled.lines,
        vec![
            "Removed retired_key: busbar 1.5.5's SQLite store did not use this setting.".to_owned(),
            "Removed input_budget_bytes: 4096 is below this store's max_out 16777216, so the upgraded bag keeps no \
             input budget."
                .to_owned(),
        ]
    );
    assert!(
        budget_floor(settled.budget).is_ok(),
        "the upgraded bag opens"
    );
    let again = settle(settled.canonical.as_deref().expect("converted")).expect("accepted");
    assert_eq!(again.canonical, None, "the settled bag is a fixed point");
    // A clamped busy timeout makes a 1.5.x bag too; max_out itself stays.
    let clamped = settle(br#"{"busy_timeout_ms":2147483647,"input_budget_bytes":16777215}"#)
        .expect("converts");
    assert_eq!(clamped.budget, usize::MAX);
    let at = settle(br#"{"retired_key":"x","input_budget_bytes":16777216}"#).expect("converts");
    assert_eq!(at.budget, 16777216);
    // A current bag keeps what it says, and open's floor refuses it.
    let current = settle(br#"{"input_budget_bytes":4096}"#).expect("accepted");
    assert_eq!(current.budget, 4096);
    assert!(budget_floor(current.budget).is_err());
}

/// s1 (designer 1, STORE-ATOMIC-POINTS 21:44): the schema's minimum for `input_budget_bytes` equals `max_out`, pinned to
/// the const `open`'s floor reads. It is stated for a current bag (no keys converted or dropped); a 1.5.x bag keeps the
/// positive minimum, because settle drops its budget under `max_out` and the upgraded bag opens (u1), and core
/// validates the bag against this schema before `open`.
#[test]
fn the_schema_minimum_for_a_current_bag_is_max_out() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    assert_eq!(
        schema["then"]["properties"]["input_budget_bytes"]["minimum"],
        serde_json::json!(crate::engine::OUT_MAX),
        "a current bag's input_budget_bytes minimum is max_out"
    );
    assert_eq!(
        schema["if"],
        serde_json::json!({
            "propertyNames": {"enum": ["db_path", "busy_timeout_ms", "input_budget_bytes"]},
            "properties": {
                "busy_timeout_ms": {
                    "type": ["integer", "null"],
                    "minimum": 0,
                    "maximum": MAX_BUSY_MS,
                    "x-busbar-integer-token": "unsigned"
                }
            }
        }),
        "the max_out minimum applies when settlement keeps every key unchanged"
    );
}

#[test]
fn check_rejects_nul_bytes_and_paths_without_a_file_name() {
    for raw in ["/tmp/a\0b.db", "file:/tmp/a\0b.db", "/", ".", "file:///"] {
        assert_eq!(
            crate::schema::parsed_path(std::path::Path::new(raw)).err(),
            Some(crate::schema::Error::Unsupported),
            "parsed_path: {raw:?}"
        );
        let bag = serde_json::json!({ "db_path": raw }).to_string();
        let settings = settle(bag.as_bytes())
            .expect("the bag itself settles")
            .settings;
        let fail = settings.check_location().expect_err("check refuses it");
        assert_eq!(
            fail.code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "{raw:?}"
        );
    }
}

#[test]
fn check_and_location_reject_negative_uri_cases() {
    for uri in [
        "file:/tmp/a%00b.db",
        "file:/tmp/a%2",
        "file:/tmp/a%ZZb.db",
        "file:/tmp/a%FFb.db",
        "file://otherhost/tmp/a.db",
        "file://remote.example/db?mode=memory",
        "file:/tmp/a.db?readonly",
        "file:/tmp/a.db?mode=rw&mode=rwc",
    ] {
        assert_eq!(
            crate::schema::parsed_path(std::path::Path::new(uri)).err(),
            Some(crate::schema::Error::Unsupported),
            "parsed_path: {uri}"
        );
        let bag = serde_json::json!({ "db_path": uri }).to_string();
        let settings = settle(bag.as_bytes())
            .expect("the bag itself settles")
            .settings;
        let check_fail = settings.check_location().expect_err("check refuses it");
        assert_eq!(
            check_fail.code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "check_location: {uri}"
        );
        let loc_fail = match settings.location() {
            Err(fail) => fail,
            Ok(_) => panic!("location unexpectedly accepted {uri}"),
        };
        assert_eq!(
            loc_fail.code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "location: {uri}"
        );
    }
}

#[cfg(unix)]
#[test]
fn configured_path_refuses_hard_linked_database_file() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-sqlite-hardlink-{}-{}",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let primary = dir.join("primary.db");
    let alias = dir.join("alias.db");
    std::fs::write(&primary, b"").unwrap();
    std::fs::hard_link(&primary, &alias).unwrap();

    assert_eq!(
        crate::schema::configured_path(&primary).err(),
        Some(crate::schema::Error::Unsupported),
        "primary path with hard-link alias must be refused"
    );
    assert_eq!(
        crate::schema::configured_path(&alias).err(),
        Some(crate::schema::Error::Unsupported),
        "hard-link alias must be refused"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
