// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-09 (STORE-OSS-TESTS): the README's `db_path` promises, each pinned by a test. A new file is created
//! owner-only (`0600`), as a plain path or through a `file:` URI; `:memory:` and its URI spellings are in-process and
//! non-durable while the info answer still declares `DUR_LOCAL`; an absent or `null` `db_path` opens
//! `busbar-governance.db` relative to the working directory; and the `file:` URI spellings the README accepts are
//! accepted by both `check` and `open`.

use super::*;

/// A URI path segment: the scratch path with the reserved bytes a temp directory may carry escaped.
pub(super) fn uri_path(path: &std::path::Path) -> String {
    path.to_str()
        .expect("a UTF-8 scratch path")
        .replace('%', "%25")
        .replace(' ', "%20")
        .replace('?', "%3F")
        .replace('#', "%23")
}

fn settings_for(db_path: &str) -> Settings {
    let bag = serde_json::json!({ "db_path": db_path }).to_string();
    settle(bag.as_bytes()).expect("the bag settles").settings
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("the store file exists")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
#[test]
fn a_new_store_file_is_created_0600_as_a_plain_path_and_through_a_file_uri() {
    let scratch = Scratch::new("oss-0600");
    let plain = scratch.settings();
    drop(Engine::open(&plain, usize::MAX, &mut identities()).expect("creates the plain path"));
    assert_eq!(mode_of(&scratch.0.join("native.db")), 0o600);

    let via_uri = scratch.0.join("via uri.db");
    for (spelling, file) in [
        (
            format!("file:{}?mode=rwc", uri_path(&via_uri)),
            via_uri.clone(),
        ),
        (
            format!("file:{}", uri_path(&scratch.0.join("bare uri.db"))),
            scratch.0.join("bare uri.db"),
        ),
    ] {
        assert!(!file.exists(), "{spelling}");
        drop(
            Engine::open(&settings_for(&spelling), usize::MAX, &mut identities())
                .unwrap_or_else(|e| panic!("{spelling}: {e:?}")),
        );
        assert_eq!(mode_of(&file), 0o600, "{spelling}");
    }
    // The 0600 file is the one SQLite opened: a reopen reads the same store.
    let reopened = Engine::open(&plain, usize::MAX, &mut identities()).expect("reopens");
    assert!(!reopened.memory);
}

#[cfg(unix)]
#[test]
fn a_preexisting_group_or_world_accessible_store_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new("oss-permissive");
    let path = scratch.0.join("native.db");
    std::fs::write(&path, b"").unwrap();
    for mode in [0o644, 0o640, 0o604, 0o660] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let fail = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
            .err()
            .unwrap_or_else(|| panic!("mode {mode:o} must be refused"));
        assert_eq!(fail.code(), refused::R_CONFIG, "mode {mode:o}");
        assert_eq!(std::fs::read(&path).unwrap(), b"", "nothing written");

        let rw_uri = format!("file:{}?mode=rw", uri_path(&path));
        let rw_fail = Engine::open(&settings_for(&rw_uri), usize::MAX, &mut identities())
            .err()
            .unwrap_or_else(|| panic!("mode=rw on {mode:o} must be refused"));
        assert_eq!(rw_fail.code(), refused::R_CONFIG, "mode=rw {mode:o}");
    }
    // Tightening the file to owner-only 0600 allows open to initialize and serve it.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let engine = Engine::open(&scratch.settings(), usize::MAX, &mut identities())
        .expect("0600 pre-existing file opens");
    assert!(!engine.memory);
}

#[test]
fn memory_spellings_are_in_process_and_non_durable_and_info_still_declares_dur_local() {
    for spelling in [
        ":memory:",
        "file::memory:",
        "file::memory:?mode=rwc",
        "file::memory:?cache=private",
        "file:%3Amemory%3A",
        "file:%3amemory:?mode=rw",
        "file::mem%6Fry%3a?mode=rwc&cache=private#ignored",
        "file:busbar-oss-memory?mode=memory",
    ] {
        let settings = settings_for(spelling);
        let first = Engine::open(&settings, usize::MAX, &mut identities())
            .unwrap_or_else(|e| panic!("{spelling}: {e:?}"));
        assert!(first.memory, "{spelling} opens a memory database");
        let c = candidate(1, 1, vec![put(b"op-receipt", b"redeemed")]);
        assert_eq!(code(&first, &c), wire::COMMIT_APPLIED, "{spelling}");
        assert_eq!(get(&first, b"op-receipt"), Some(b"redeemed".to_vec()));
        // README: the info response still declares the static DUR_LOCAL; it does not report memory as ephemeral.
        assert_eq!(first.info_rec().durability, wire::DUR_LOCAL, "{spelling}");
        drop(first);
        // The process ended: everything, the op_id receipt included, is gone.
        let second = Engine::open(&settings, usize::MAX, &mut identities())
            .unwrap_or_else(|e| panic!("{spelling}: {e:?}"));
        assert!(second.memory);
        assert_eq!(
            get(&second, b"op-receipt"),
            None,
            "{spelling} is not durable"
        );
        assert_eq!(
            code(&second, &c),
            wire::COMMIT_APPLIED,
            "{spelling}: the receipt is gone, so the same op applies afresh"
        );
    }
    assert!(
        !std::path::Path::new("busbar-oss-memory").exists(),
        "mode=memory names no file on disk"
    );
    // The WARN the README promises is the door's, on every memory open.
    let door = include_str!("../door.rs");
    assert!(door.contains("if engine.memory {"));
    assert!(
        door.contains("SQLite store is in memory: all data will be lost when this process stops")
    );
}

#[test]
fn an_absent_or_null_db_path_opens_busbar_governance_db_in_the_working_directory() {
    for bag in [
        &b""[..],
        b"{}",
        br#"{"db_path":null}"#,
        br#"{"busy_timeout_ms":10}"#,
    ] {
        let settings = settle(bag).expect("settles").settings;
        assert_eq!(
            settings.db_path,
            "busbar-governance.db",
            "{}",
            String::from_utf8_lossy(bag)
        );
        assert!(settings.check_location().is_ok());
        let location = settings.location().expect("the default resolves");
        let cwd = std::env::current_dir()
            .expect("a working directory")
            .canonicalize()
            .expect("canonical");
        assert_eq!(location.path, cwd.join("busbar-governance.db"));
        assert!(location.create, "the default is created when missing");
    }
    // The default is kept out of the canonical bag: an absent db_path is not rewritten into one.
    assert_eq!(settle(b"{}").unwrap().canonical, None);
}

#[test]
fn the_file_uri_spellings_the_readme_accepts_pass_check_and_open() {
    let scratch = Scratch::new("oss-uri-accepts");
    let file = scratch.0.join("accepted.db");
    let path = uri_path(&file);
    let canonical_dir = scratch.0.canonicalize().expect("canonical scratch");
    for (spelling, create) in [
        (format!("file:{path}"), true),
        (format!("file:{path}?mode=rwc"), true),
        (format!("file:{path}?mode=rw"), false),
        (format!("file:{path}?cache=private"), true),
        (format!("file:{path}?mode=rwc&cache=private"), true),
        (format!("file:{path}?cache=private&mode=rw"), false),
        (format!("file://{path}"), true),
        (format!("file://localhost{path}"), true),
        (format!("file:{path}#fragment"), true),
    ] {
        let settings = settings_for(&spelling);
        assert!(
            settings.check_location().is_ok(),
            "check accepts {spelling}"
        );
        let location = settings
            .location()
            .unwrap_or_else(|e| panic!("open accepts {spelling}: {e:?}"));
        assert_eq!(
            location.path,
            canonical_dir.join("accepted.db"),
            "{spelling} names the decoded file"
        );
        assert_eq!(location.create, create, "{spelling}");
    }
    // mode=memory is accepted too, and names no file.
    for spelling in [
        format!("file:{path}?mode=memory"),
        format!("file:{path}?mode=memory&cache=private"),
    ] {
        let settings = settings_for(&spelling);
        assert!(
            settings.check_location().is_ok(),
            "check accepts {spelling}"
        );
        let location = settings.location().expect("open accepts it");
        assert_eq!(
            location.path,
            std::path::PathBuf::from(":memory:"),
            "{spelling}"
        );
    }
    assert!(!file.exists(), "resolving a location writes nothing");
    // And an accepted URI opens end to end (rwc creates, rw then reopens it).
    drop(
        Engine::open(
            &settings_for(&format!("file:{path}?mode=rwc&cache=private")),
            usize::MAX,
            &mut identities(),
        )
        .expect("rwc opens"),
    );
    assert!(file.exists());
    drop(
        Engine::open(
            &settings_for(&format!("file:{path}?mode=rw")),
            usize::MAX,
            &mut identities(),
        )
        .expect("rw reopens"),
    );
}
