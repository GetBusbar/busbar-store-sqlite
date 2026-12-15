// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rule S10: a plugin's file access is allowed by its DECLARED need. The SQLite store opens its database file, so
//! both the logic crate and the dropped-in cdylib must declare `needs = ["filesystem"]` under
//! `[package.metadata.busbar]`.

use std::path::PathBuf;

/// Strip a `# ...` TOML comment outside double/single quotes on one line.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let mut escape = false;
    for (i, b) in line.bytes().enumerate() {
        match quote {
            Some(b'"') if escape => escape = false,
            Some(b'"') if b == b'\\' => escape = true,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'#' => return &line[..i],
            None => {}
        }
    }
    line
}

/// The `needs = [...]` value inside `[package.metadata.busbar]` (single- or multi-line, comments stripped).
fn needs_array(text: &str) -> Option<String> {
    let mut in_table = false;
    let mut collecting = false;
    let mut buf = String::new();
    for raw in text.lines() {
        let t = strip_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        if !collecting && t.starts_with('[') {
            in_table = t == "[package.metadata.busbar]";
            continue;
        }
        if !in_table {
            continue;
        }
        if !collecting {
            if let Some(rest) = t.strip_prefix("needs") {
                let rest = rest.trim_start();
                if let Some(rhs) = rest.strip_prefix('=') {
                    let rhs = rhs.trim_start();
                    if let Some(after) = rhs.strip_prefix('[') {
                        collecting = true;
                        if let Some((inner, _)) = after.split_once(']') {
                            return Some(inner.to_owned());
                        }
                        buf.push_str(after);
                        buf.push(' ');
                    }
                }
            }
        } else if let Some((inner, _)) = t.split_once(']') {
            buf.push_str(inner);
            return Some(buf);
        } else {
            buf.push_str(t);
            buf.push(' ');
        }
    }
    None
}

fn declares_filesystem(manifest: PathBuf) {
    let text = std::fs::read_to_string(&manifest).expect("read Cargo.toml");
    let array = needs_array(&text).unwrap_or_else(|| {
        panic!(
            "{}: no needs array under [package.metadata.busbar]",
            manifest.display()
        )
    });
    let has_filesystem = array
        .split(',')
        .map(str::trim)
        .any(|item| item == "\"filesystem\"" || item == "'filesystem'");
    assert!(
        has_filesystem,
        "{}: needs lacks \"filesystem\": [{array}]",
        manifest.display()
    );
}

#[test]
fn declares_filesystem_need() {
    let own = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    declares_filesystem(own.join("Cargo.toml"));
    declares_filesystem(own.join("../store-sqlite/Cargo.toml"));
}
