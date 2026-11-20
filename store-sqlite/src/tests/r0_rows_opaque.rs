// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OP-S3 (ARCH X08): the 1.5.5 data step copies every table no core-kind tag reads as opaque legacy rows
//! (`R0_ROW`: the table id, then the row's cells as stored). The store gives no column a meaning: it groups,
//! clamps and converts nothing, so every count arrives exactly as the 1.5.5 table holds it and core's migrate
//! (with the plane's legacy map) is the one reader of what a column means.

use crate::cells::{self, Cell};
use crate::migrate::Arm;
use crate::migrate_tests::{admit, go, import, path_text, quick, scratch, RECOVERABLE};
use busbar_plugin_abi::store as wire;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;

/// The 1.5.5 tables no core-kind tag reads, other than the store's bookkeeping.
const LEGACY: [&str; 3] = ["keys", "usage_windows", "usage_metering"];

/// One stored value as an owned cell image, comparable with a decoded cell.
#[derive(Debug, Clone, PartialEq)]
enum Owned {
    Null,
    Int(i64),
    Real(u64),
    Text(String),
    Blob(Vec<u8>),
}

impl Owned {
    fn of(value: ValueRef<'_>) -> Self {
        match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(v) => Self::Int(v),
            ValueRef::Real(v) => Self::Real(v.to_bits()),
            ValueRef::Text(t) => Self::Text(String::from_utf8(t.to_vec()).unwrap()),
            ValueRef::Blob(b) => Self::Blob(b.to_vec()),
        }
    }

    fn cell(c: &Cell<'_>) -> Self {
        match c {
            Cell::Null => Self::Null,
            Cell::Int(v) => Self::Int(*v),
            Cell::Real(v) => Self::Real(*v),
            Cell::Text(t) => Self::Text((*t).to_owned()),
            Cell::Blob(b) => Self::Blob(b.to_vec()),
        }
    }
}

/// Every row of `busbar155_<table>`, each as its cells in the table's column order, sorted.
fn source_rows(c: &Connection, name: &str) -> Vec<Vec<Owned>> {
    let mut st = c
        .prepare(&format!("SELECT * FROM busbar155_{name}"))
        .unwrap();
    let n = st.column_count();
    let mut rows: Vec<Vec<Owned>> = st
        .query_map([], |r| {
            Ok((0..n).map(|i| Owned::of(r.get_ref(i).unwrap())).collect())
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    rows
}

/// The legacy rows in IMPORT, by table id: each row's cells after the table id, sorted.
fn legacy_rows(rows: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<String, Vec<Vec<Owned>>> {
    let mut out: BTreeMap<String, Vec<Vec<Owned>>> = BTreeMap::new();
    for (key, value) in rows {
        if cells::tag_of(key) != Some(wire::R0_ROW) {
            continue;
        }
        let decoded = cells::decode(value).unwrap();
        let Some(Cell::Text(name)) = decoded.first() else {
            panic!("a legacy row starts with its TEXT table id");
        };
        let key_cells = cells::decode(&key[1..]).unwrap();
        assert_eq!(
            key_cells.first(),
            Some(&Cell::Text(*name)),
            "the key leads with the table id"
        );
        out.entry((*name).to_owned())
            .or_default()
            .push(decoded[1..].iter().map(Owned::cell).collect());
    }
    for rows in out.values_mut() {
        rows.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    }
    out
}

/// Every legacy table arrives row for row and cell for cell; no row is written under the retired tags whose
/// column order carried plane meaning.
#[test]
fn r0_rows_copy_every_legacy_table_cell_for_cell() {
    let path = scratch(RECOVERABLE);
    assert_eq!(
        go(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
    let rows = import(&path);
    for retired in [wire::R0_KEY, wire::R0_USAGE, wire::R0_METERING] {
        assert!(
            rows.iter()
                .all(|(key, _)| cells::tag_of(key) != Some(retired)),
            "no IMPORT row under R0 tag {retired}"
        );
    }
    let copied = legacy_rows(&rows);
    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    for name in LEGACY {
        let source = source_rows(&c, name);
        assert!(!source.is_empty(), "the fixture holds `{name}` rows");
        assert_eq!(
            copied.get(name),
            Some(&source),
            "`{name}` copied cell for cell"
        );
    }
    assert_eq!(
        copied.keys().map(String::as_str).collect::<Vec<_>>(),
        {
            let mut names = LEGACY.to_vec();
            names.sort_unstable();
            names
        },
        "only the legacy tables are legacy rows"
    );
}

/// Money: the counts arrive exactly as stored, with no clamp and no grouping: a negative counter stays negative
/// (what it means is core's), the largest counter stays whole, a usage row with no head row stays one row, and the
/// totals of every counter column over the legacy rows equal the 1.5.5 table's own totals.
#[test]
fn r0_rows_round_trip_totals_exact() {
    let path = scratch(RECOVERABLE);
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch(
            "INSERT INTO usage_windows(window_start,bucket_id,model,requests,billable_requests,tokens_input,\
             tokens_output,tokens_cache_read,tokens_cache_write) VALUES(1,'b-x08','m-x08',-5,3,9223372036854775807,\
             7,0,-1);\
             INSERT INTO usage_metering(bucket,key_id,provider,model,requests,billable_requests,tokens_input,\
             tokens_output,tokens_cache_read,tokens_cache_write) VALUES('2026-11-19','k-x08','p-x08','m-x08',\
             -2,1,9223372036854775807,11,13,-17);",
        )
        .unwrap();
    }
    assert_eq!(
        go(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
    let copied = legacy_rows(&import(&path));
    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    for name in ["usage_windows", "usage_metering"] {
        let rows = &copied[name];
        assert_eq!(rows, &source_rows(&c, name), "`{name}` cell for cell");
        let columns: Vec<String> = c
            .prepare(&format!(
                "SELECT name FROM pragma_table_info('busbar155_{name}') ORDER BY cid"
            ))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (i, column) in columns.iter().enumerate() {
            let ints: Vec<i64> = rows
                .iter()
                .filter_map(|r| match r[i] {
                    Owned::Int(v) => Some(v),
                    _ => None,
                })
                .collect();
            if ints.len() != rows.len() {
                continue;
            }
            let copied_total: i128 = ints.iter().map(|v| i128::from(*v)).sum();
            let mut st = c
                .prepare(&format!("SELECT \"{column}\" FROM busbar155_{name}"))
                .unwrap();
            let source_total: i128 = st
                .query_map([], |r| r.get::<_, i64>(0))
                .unwrap()
                .map(|v| i128::from(v.unwrap()))
                .sum();
            assert_eq!(
                copied_total, source_total,
                "`{name}.{column}` total, exactly"
            );
        }
        let planted = rows
            .iter()
            .find(|r| r.contains(&Owned::Text("m-x08".to_owned())))
            .expect("the planted row is one legacy row of its own");
        assert!(
            planted.contains(&Owned::Int(i64::MAX)),
            "the largest counter stays whole"
        );
        assert!(
            planted.iter().any(|v| matches!(v, Owned::Int(n) if *n < 0)),
            "a negative counter is not clamped by the store"
        );
    }
}

/// The data step names no column and no plane concept of the tables it copies: the store gives them no meaning.
/// (It names its own legacy tables only to state each one's role, DESIGN-REFINE R2.)
#[test]
fn r0_rows_carry_no_column_meaning() {
    let source = include_str!("../migrate.rs");
    for word in [
        "model",
        "provider",
        "tokens_",
        "allowed_pools",
        "max(",
        "HEADLESS",
    ] {
        assert!(!source.contains(word), "migrate.rs names `{word}`");
    }
}

/// DESIGN-REFINE R2: one `R0_HEAD` per legacy table, before core reads its rows: key = the tag and the TEXT table
/// id; value = the TEXT table id, INT role (the retired tag its records held in 1.5.5), INT `pk_cells`, then one
/// TEXT name per cell that follows the table id in each of its rows. Every legacy row has exactly as many cells
/// after its table id as its head names, and exactly `pk_cells` key cells after its table id.
#[test]
fn r0_rows_head_names_every_cell() {
    let path = scratch(RECOVERABLE);
    assert_eq!(
        go(path_text(&path), &mut admit, &quick()),
        Ok(Arm::Migrated)
    );
    let rows = import(&path);
    let c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut heads: BTreeMap<String, (i64, usize, usize)> = BTreeMap::new();
    for (key, value) in &rows {
        if cells::tag_of(key) != Some(wire::R0_HEAD) {
            continue;
        }
        let cells = cells::decode(value).unwrap();
        let (Some(Cell::Text(name)), Some(Cell::Int(role)), Some(Cell::Int(pk))) =
            (cells.first(), cells.get(1), cells.get(2))
        else {
            panic!("a head is TEXT table id, INT role, INT pk_cells");
        };
        assert_eq!(
            cells::decode(&key[1..]).unwrap(),
            vec![Cell::Text(name)],
            "the head key is the tag and the table id"
        );
        let names: Vec<&str> = cells[3..]
            .iter()
            .map(|n| match n {
                Cell::Text(t) => *t,
                other => panic!("a column name is TEXT: {other:?}"),
            })
            .collect();
        let physical: Vec<String> = c
            .prepare(&format!(
                "SELECT name FROM pragma_table_info('busbar155_{name}') ORDER BY cid"
            ))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(names, physical, "`{name}` names every column, in row order");
        let primary: i64 = c
            .query_row(
                &format!("SELECT count(*) FROM pragma_table_info('busbar155_{name}') WHERE pk > 0"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(*pk, primary, "`{name}` pk_cells");
        let fresh = heads.insert(
            (*name).to_owned(),
            (*role, names.len(), usize::try_from(*pk).unwrap()),
        );
        assert!(fresh.is_none(), "one head per table");
    }
    let roles: Vec<(&str, i64)> = heads.iter().map(|(n, h)| (n.as_str(), h.0)).collect();
    assert_eq!(
        roles,
        [
            ("keys", i64::from(wire::R0_KEY)),
            ("usage_metering", i64::from(wire::R0_METERING)),
            ("usage_windows", i64::from(wire::R0_USAGE)),
        ]
    );
    let mut seen = 0;
    for (key, value) in &rows {
        if cells::tag_of(key) != Some(wire::R0_ROW) {
            continue;
        }
        let row = cells::decode(value).unwrap();
        let Some(Cell::Text(name)) = row.first() else {
            panic!("a legacy row starts with its table id");
        };
        let (_, width, pk) = heads[*name];
        assert_eq!(row.len() - 1, width, "`{name}`: the head names every cell");
        assert_eq!(
            cells::decode(&key[1..]).unwrap().len() - 1,
            pk,
            "`{name}` key cells"
        );
        seen += 1;
    }
    assert!(seen > 0);
}
