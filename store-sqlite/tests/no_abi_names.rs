// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies plugin source files do not reference raw `busbar_plugin_sdk` wire paths directly.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Star,
    Bang,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for i in 0..toks.len() {
        if toks[i].1 != Tok::Word(ROOT.into()) {
            continue;
        }
        if toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path) {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        } else if renamed(&toks, i) {
            found.push((toks[i].0, format!("{ROOT} as _")));
        }
    }
    found
}

/// Whether the name at `at` is followed by `as <name>`.
fn renamed(toks: &[(usize, Tok)], at: usize) -> bool {
    matches!(toks.get(at + 1), Some((_, Tok::Word(w))) if w == "as")
}

/// Whether an import that ends at `path` (below the root) binds a name whose later use the scan cannot follow:
/// the root under another name, or a module that holds a wire item of `PAIRS`.
fn hides(path: &[String], renamed: bool) -> bool {
    match path {
        [] => renamed,
        [module] => PAIRS.iter().any(|(m, _)| m == module),
        _ => false,
    }
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            let end = match toks.get(at + 1) {
                Some((_, Tok::Path)) => walk_tree(toks, at + 2, prefix, found),
                // A macro call names no module.
                Some((_, Tok::Bang)) => at + 2,
                _ => {
                    let renamed = renamed(toks, at);
                    let bound = prefix.len() - usize::from(seg == "self");
                    if hides(&prefix[1..bound], renamed) {
                        found.push((*line, prefix.join("::")));
                    }
                    at + if renamed { 3 } else { 1 }
                }
            };
            prefix.pop();
            end
        }
        Some((line, Tok::Star)) => {
            if hides(&prefix[1..], true) {
                found.push((*line, format!("{}::*", prefix.join("::"))));
            }
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Star)),
            ('!', _, _) => out.push((line, Tok::Bang)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut hashes = 0;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if chars.next_if_eq(&'"').is_some() {
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    // `r#name` is the identifier `name`.
                    if word == "r" && hashes == 1 {
                        word.clear();
                        while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                            word.push(c);
                        }
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn an_import_that_hides_the_root_or_a_wire_module_is_reported() {
    let missed: Vec<&str> = [
        "use busbar_plugin_sdk as sdk; type T = sdk::records::Rec;",
        "extern crate busbar_plugin_sdk as sdk;",
        "use busbar_plugin_sdk::{self as sdk};",
        "use busbar_plugin_sdk::*;",
        "use busbar_plugin_sdk::{fail::Fail, *};",
        "use busbar_plugin_sdk::host; type T = host::HostFns;",
        "use busbar_plugin_sdk::host as h;",
        "use busbar_plugin_sdk::{fail::Fail, host};",
        "use busbar_plugin_sdk::host::{self};",
        "use busbar_plugin_sdk::host::{self as h, level};",
        "use busbar_plugin_sdk::host::*;",
    ]
    .into_iter()
    .filter(|src| scan(src).is_empty())
    .collect();
    assert!(missed.is_empty(), "not reported: {missed:#?}");

    for allowed in [
        "use busbar_plugin_sdk::host::{level, HostExt};",
        "use busbar_plugin_sdk::store::IMPORT_NS;",
        "use busbar_plugin_sdk::typed::store as wire;",
        "use busbar_plugin_sdk::typed::store::{self as wire, room, Bad};",
        "use busbar_plugin_sdk::{fail::Fail as wire, secure::SecureVec};",
        "busbar_plugin_sdk::export!(busbar_store_sqlite::PLUGIN);",
    ] {
        assert!(scan(allowed).is_empty(), "reported: {allowed}");
    }
}

#[test]
fn a_raw_identifier_does_not_hide_the_code_after_it() {
    let lines = |src: &str| -> Vec<usize> { scan(src).into_iter().map(|(line, _)| line).collect() };
    assert_eq!(
        lines("fn f(r#type: u8) {}\nuse busbar_plugin_sdk::records::Rec;"),
        [2]
    );
    assert_eq!(lines("use busbar_plugin_sdk::r#records::Rec;"), [1]);
    assert_eq!(
        lines("const S: &str = r#\"busbar_plugin_sdk::records\"#;\nuse busbar_plugin_sdk::records::Rec;"),
        [2]
    );
}
