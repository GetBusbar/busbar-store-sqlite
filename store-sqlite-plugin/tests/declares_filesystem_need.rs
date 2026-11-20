// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rule S10: a plugin's file access is allowed by its DECLARED need. The SQLite store opens its database file, so
//! both the logic crate and the dropped-in cdylib must declare `needs = ["filesystem"]` under
//! `[package.metadata.busbar]`.

use std::path::PathBuf;

/// The `needs = [...]` line inside the `[package.metadata.busbar]` table of a manifest, if any.
fn needs_line(text: &str) -> Option<&str> {
    let mut in_table = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_table = t == "[package.metadata.busbar]";
            continue;
        }
        if in_table && t.starts_with("needs") {
            return Some(t);
        }
    }
    None
}

fn declares_filesystem(manifest: PathBuf) {
    let text = std::fs::read_to_string(&manifest).expect("read Cargo.toml");
    let line = needs_line(&text).unwrap_or_else(|| {
        panic!(
            "{}: no needs under [package.metadata.busbar]",
            manifest.display()
        )
    });
    assert!(
        line.contains("\"filesystem\""),
        "{}: needs lacks \"filesystem\": {line}",
        manifest.display()
    );
}

#[test]
fn declares_filesystem_need() {
    let own = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    declares_filesystem(own.join("Cargo.toml"));
    declares_filesystem(own.join("../store-sqlite/Cargo.toml"));
}
