// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Holds the engine pin, the dependency policy and the README to what the files they describe really say.

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The value of `key = "..."` in a dependency row, with the key quoted or bare.
fn field<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let bare = format!(" {key} = \"");
    let quoted = format!(" \"{key}\" = \"");
    let (_, value) = row.split_once(&bare).or_else(|| row.split_once(&quoted))?;
    value.split('"').next()
}

/// The rows of the root `[workspace.dependencies]` table as (key, value).
fn workspace_rows(manifest: &str) -> Vec<(&str, &str)> {
    manifest
        .lines()
        .skip_while(|l| *l != "[workspace.dependencies]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(" = "))
        .map(|(key, value)| (key.trim_matches('"'), value))
        .collect()
}

fn locked_source<'a>(lock: &'a str, package: &str) -> &'a str {
    lock.split("[[package]]")
        .find(|e| e.contains(&format!("\nname = \"{package}\"\n")))
        .and_then(|e| e.lines().find_map(|l| l.strip_prefix("source = \"")))
        .unwrap_or_else(|| panic!("Cargo.lock has no source for {package}"))
        .trim_end_matches('"')
}

/// CI writes the commit it resolved into `.busbar-ref`, so the file names the row's tag or a full commit.
#[test]
fn the_engine_tag_is_locked_to_one_commit_and_not_documented_as_a_commit() {
    let pin_file = read(".busbar-ref");
    let pin = pin_file.split_whitespace().next().expect("a pin");
    let manifest = read("Cargo.toml");
    let rows = workspace_rows(&manifest);
    let (_, row) = rows
        .iter()
        .find(|(key, _)| *key == "busbar-plugin-sdk")
        .expect("the workspace table has the SDK row");
    let selector = match (field(row, "rev"), field(row, "tag"), field(row, "branch")) {
        (Some(rev), None, None) if is_commit(rev) => format!("?rev={rev}"),
        (None, Some(tag), None) => {
            assert!(
                pin == tag || is_commit(pin),
                "`.busbar-ref` names `{pin}`, the SDK row `{tag}`"
            );
            format!("?tag={tag}")
        }
        _ => panic!("the SDK row names neither one tag nor a full commit: {row}"),
    };
    let lock = read("Cargo.lock");
    let source = locked_source(&lock, "busbar-plugin-sdk");
    assert_eq!(source, locked_source(&lock, "busbar-ffi"));
    let (from, commit) = source.split_once('#').expect("a locked commit");
    assert!(from.ends_with(&selector), "{from} is not {selector}");
    assert!(is_commit(commit), "locked to `{commit}`");

    let mut stale = Vec::new();
    for rel in ["CONTRIBUTING.md", "Cargo.toml"] {
        let text = read(rel);
        for claim in [
            "commit in `.busbar-ref`",
            "named by git rev",
            "at the pin in `.busbar-ref`",
            "runtime SDK revision in `.busbar-ref`",
        ] {
            if text.contains(claim) {
                stale.push(format!("{rel}: {claim}"));
            }
        }
    }
    assert!(
        stale.is_empty(),
        "`.busbar-ref` names a tag; Cargo.lock holds the commit: {stale:#?}"
    );
}

#[test]
fn the_readme_build_commands_hold_the_lockfile() {
    let readme = read("README.md");
    let commands: Vec<&str> = readme
        .lines()
        .filter(|l| l.starts_with("cargo ") && !l.starts_with("cargo fmt"))
        .collect();
    assert!(!commands.is_empty(), "the README has no cargo command");
    let unlocked: Vec<&&str> = commands
        .iter()
        .filter(|c| !c.contains(" --locked"))
        .collect();
    assert!(unlocked.is_empty(), "without --locked: {unlocked:#?}");
}

#[test]
fn the_readme_links_the_files_that_declare_the_filesystem_need() {
    let readme = read("README.md");
    let bullet = readme
        .lines()
        .find(|l| l.starts_with("- **Declared needs:**"))
        .expect("the README lists the declared needs");
    let linked: Vec<&str> = bullet
        .split("](")
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .collect();
    assert!(!linked.is_empty(), "the bullet links no file: {bullet}");
    for rel in linked {
        assert!(
            read(rel).contains("\"filesystem\""),
            "{rel} declares no filesystem need"
        );
    }
}

#[test]
fn the_ed25519_policy_names_the_workspace_major() {
    let manifest = read("Cargo.toml");
    let rows = workspace_rows(&manifest);
    let (_, row) = rows
        .iter()
        .find(|(key, _)| *key == "ed25519-dalek")
        .expect("the workspace table has an ed25519-dalek row");
    let major = field(row, "version")
        .and_then(|v| v.split('.').next())
        .expect("a version");
    let deny = read("deny.toml");
    let named: Vec<&str> = deny
        .split("ed25519-dalek ")
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .filter(|digits| !digits.is_empty())
        .collect();
    assert!(!named.is_empty(), "deny.toml names no ed25519-dalek major");
    assert!(
        named.iter().all(|m| *m == major),
        "the workspace takes ed25519-dalek {major}; deny.toml names {named:?}"
    );
}

type Version = (u64, u64, u64);

/// A plain `1`, `0.22` or `1.0.6`, and how many parts it writes.
fn version(text: &str) -> (Version, usize) {
    let parts: Vec<u64> = text
        .split('.')
        .map(|p| {
            p.parse()
                .unwrap_or_else(|_| panic!("`{text}` is not a plain version"))
        })
        .collect();
    let part = |i: usize| parts.get(i).copied().unwrap_or(0);
    ((part(0), part(1), part(2)), parts.len())
}

/// The versions an exact or caret requirement admits: from the first, up to but not including the second.
fn admitted(requirement: &str) -> (Version, Version) {
    if let Some(exact) = requirement.strip_prefix('=') {
        let (v, _) = version(exact);
        return (v, (v.0, v.1, v.2 + 1));
    }
    let (v, written) = version(requirement);
    let end = if v.0 > 0 || written == 1 {
        (v.0 + 1, 0, 0)
    } else if v.1 > 0 || written == 2 {
        (0, v.1 + 1, 0)
    } else {
        (0, 0, v.2 + 1)
    };
    (v, end)
}

#[test]
fn no_version_ban_rejects_everything_a_workspace_row_admits() {
    let manifest = read("Cargo.toml");
    let deny = read("deny.toml");
    let bans: Vec<(&str, &str)> = deny
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| field(l, "crate"))
        .filter_map(|spec| spec.split_once(':'))
        .collect();
    let (mut checked, mut rejected) = (0, Vec::new());
    for (key, row) in workspace_rows(&manifest) {
        let name = field(row, "package").unwrap_or(key);
        let ranges: Vec<&str> = bans
            .iter()
            .filter(|(krate, _)| *krate == name)
            .map(|(_, range)| *range)
            .collect();
        if ranges.is_empty() {
            continue;
        }
        checked += 1;
        let requirement = field(row, "version").unwrap_or_else(|| row.trim_matches('"'));
        let (mut start, mut end) = admitted(requirement);
        for range in &ranges {
            if let Some(low) = range.strip_prefix(">=") {
                end = end.min(version(low).0);
            } else if let Some(high) = range.strip_prefix('<') {
                start = start.max(version(high).0);
            } else {
                panic!("{name}: unread ban range `{range}`");
            }
        }
        if start >= end {
            rejected.push(format!("{name} {requirement}: banned {ranges:?}"));
        }
    }
    assert!(checked > 0, "no workspace row has a version ban");
    assert!(rejected.is_empty(), "{rejected:#?}");
}
