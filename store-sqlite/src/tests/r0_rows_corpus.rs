// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies emitted `R0_HEAD` and `R0_ROW` records for 1.5.5 fixtures match the checked-in `.records.tsv` corpus.

use crate::cells::{self, Cell};
use crate::migrate::Arm;
use crate::migrate_tests::{admit, go, import, path_text, quick, ScratchDb};
use busbar_plugin_sdk::store as wire;
use rusqlite::Connection;

const CASES: [(&str, &str, &str); 2] = [
    (
        "keys_reach",
        include_str!("../../tests/fixtures/1.5.5/keys_reach.sql"),
        include_str!("../../tests/fixtures/1.5.5/keys_reach.records.tsv"),
    ),
    (
        "ledger_every_column",
        include_str!("../../tests/fixtures/1.5.5/ledger_every_column.sql"),
        include_str!("../../tests/fixtures/1.5.5/ledger_every_column.records.tsv"),
    ),
];

fn render(cell: &Cell<'_>) -> String {
    match cell {
        Cell::Null => "n".to_owned(),
        Cell::Int(v) => format!("i:{v}"),
        Cell::Text(t) => format!("t:{t}"),
        other => panic!("the corpus has no text form for {other:?}"),
    }
}

fn text_of<'a>(cell: Option<&Cell<'a>>) -> &'a str {
    match cell {
        Some(Cell::Text(t)) => t,
        other => panic!("not a TEXT cell: {other:?}"),
    }
}

fn int_of(cell: Option<&Cell<'_>>) -> i64 {
    match cell {
        Some(Cell::Int(v)) => *v,
        other => panic!("not an INT cell: {other:?}"),
    }
}

fn emitted(rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value) in rows {
        let tag = cells::tag_of(key);
        if tag != Some(wire::R0_HEAD) && tag != Some(wire::R0_ROW) {
            continue;
        }
        let value = cells::decode(value).unwrap();
        let key = cells::decode(&key[1..]).unwrap();
        let table = text_of(value.first());
        assert_eq!(
            text_of(key.first()),
            table,
            "the key leads with the table id"
        );
        if tag == Some(wire::R0_HEAD) {
            let pk = usize::try_from(int_of(value.get(2))).unwrap();
            let names: Vec<&str> = value[3..].iter().map(|n| text_of(Some(n))).collect();
            out.push(format!(
                "head\t{table}\t{}\t{}\t{}",
                int_of(value.get(1)),
                names[..pk].join(","),
                names.join(",")
            ));
        } else {
            let cells: Vec<String> = value[1..].iter().map(render).collect();
            let keyed: Vec<String> = key[1..].iter().map(render).collect();
            assert_eq!(
                keyed[..],
                cells[..keyed.len()],
                "`{table}`: the key cells are the row's leading cells"
            );
            out.push(format!("row\t{table}\t{}", cells.join("\t")));
        }
    }
    out.sort();
    out
}

fn expected(tsv: &str) -> Vec<String> {
    let mut lines: Vec<String> = tsv
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}

fn build(script: &str) -> ScratchDb {
    let path = ScratchDb::new();
    let c = Connection::open(&path).unwrap();
    c.execute_batch(script).unwrap();
    path
}

#[test]
fn corpus_rows_match_engine() {
    for (case, script, tsv) in CASES {
        let path = build(script);
        assert_eq!(
            go(path_text(&path), &mut admit, &quick()),
            Ok(Arm::Migrated),
            "{case}: the 1.5.5 database migrates"
        );
        assert_eq!(
            emitted(&import(&path)),
            expected(tsv),
            "{case}: the emitted rows equal the engine corpus rows"
        );
    }
}
