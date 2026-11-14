// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owning native source reader declaration and historical interpretation.
pub(crate) const SOURCE_OWNER: [u8; 16] = *b"legacy.sqlite.v1";
use busbar_contract::persistence::{
    archive,
    lifecycle::{DocumentSemantics, Error, SourceCodec, SourceReader},
};

pub(crate) fn descriptor(physical: u32) -> Result<SourceReader, Error> {
    let documents = match physical {
        6 => DocumentSemantics::Historical,
        7..=9 => DocumentSemantics::Current,
        _ => return Err(Error::UnsupportedFormat),
    };
    SourceReader::new(SourceCodec::HistoricalV1, documents, {
        let mut hash = archive::Hasher::new();
        hash.update(include_bytes!("source_interpretation.rs"));
        hash.update(include_bytes!("source_interpretation/decode.rs"));
        hash.update(include_bytes!("lifecycle_native.rs"));
        hash.update(include_bytes!("../../Cargo.lock"));
        hash.finish()
    })
}

mod decode;
use busbar_contract::{
    persistence::{
        archive::Table,
        legacy_row::{Cell, Row},
        lifecycle::{
            source::{
                AccountingRole, HistoricalFact, RequestAggregation, SourceChunk, SourceEvidence,
            },
            SourceRow,
        },
    },
    redacted::OwnerSeal,
    Secret,
};
use decode::{HistoricalRow, Profile};

/// The one owned copy of borrowed historical bytes: a source row is lent for the import, and the
/// imported fact must own what it keeps.
fn owned_bytes(v: &[u8]) -> Vec<u8> {
    #[expect(
        clippy::disallowed_methods,
        reason = "boot: historical bytes are copied once while a source database is imported at upgrade"
    )]
    let owned: Vec<u8> = v.to_vec();
    owned
}
/// The text twin of `owned_bytes`.
fn owned_text(v: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "boot: historical text is copied once while a source database is imported at upgrade"
    )]
    let owned: String = v.to_owned();
    owned
}
fn corrupt(error: decode::Error) -> Error {
    match error {
        decode::Error::Range => Error::Bounds,
        decode::Error::Unsupported => Error::UnsupportedFormat,
        _ => Error::Corrupt,
    }
}
fn profile(physical: u32) -> Result<Profile, Error> {
    match physical {
        6 => Ok(Profile::Released6),
        7 => Ok(Profile::Dev7),
        8 => Ok(Profile::Dev8),
        9 => Ok(Profile::Dev9),
        _ => Err(Error::UnsupportedFormat),
    }
}

pub(crate) fn interpret<O: OwnerSeal>(
    physical: u32,
    table: &Table,
    original: &SourceRow<O>,
    semantic_bytes: usize,
    owner: &O,
) -> Result<SourceChunk<O>, Error> {
    let bytes = original.value.expose_own(owner);
    if bytes
        .len()
        .checked_mul(64)
        .and_then(|n| n.checked_add(1024))
        .is_none_or(|n| n > semantic_bytes)
    {
        return Err(Error::Bounds);
    }
    let profile = profile(physical)?;
    let role = if table.name == "usage_window_exact" || table.name == "usage_metering_exact" {
        AccountingRole::ExactWithSigned64Projection
    } else if profile == Profile::Dev9
        && matches!(
            table.name.as_str(),
            "usage_windows" | "usage_metering" | "usage_window_units" | "usage_metering_units"
        )
    {
        AccountingRole::Signed64Projection
    } else {
        AccountingRole::Fragment
    };
    let effective = if role == AccountingRole::Signed64Projection {
        Profile::Dev8
    } else {
        profile
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "boot: the column list of an imported historical row is gathered once per row at upgrade"
    )]
    let columns = table.columns.iter().map(String::as_str).collect::<Vec<_>>();
    let row = Row::decode(bytes).map_err(|_| Error::Corrupt)?;
    let decoded = decode::decode(effective, &table.name, &columns, row).map_err(corrupt)?;
    let fact = match decoded {
        HistoricalRow::Key { key, updated_at } => HistoricalFact::Key {
            value: key,
            updated_at,
        },
        HistoricalRow::Credential(value) => HistoricalFact::Credential {
            meta: value.meta,
            envelope: Secret::held(owned_bytes(value.envelope.unwrap_or_default())),
        },
        HistoricalRow::Denied {
            subject,
            reason,
            created_at,
        } => HistoricalFact::Denial {
            subject,
            reason,
            created_at,
        },
        HistoricalRow::Revision(value) => HistoricalFact::Revision(value),
        HistoricalRow::Usage(value) => HistoricalFact::Usage {
            bucket: value.bucket,
            window: value.window,
            model: value.model,
            requests: if value.sum_requests {
                RequestAggregation::Sum
            } else {
                RequestAggregation::Dedicated
            },
            ledger: value.ledger,
            role,
        },
        HistoricalRow::ExactUsage {
            bucket,
            window,
            ledger,
        } => HistoricalFact::Usage {
            bucket,
            window,
            model: String::new(),
            requests: RequestAggregation::Dedicated,
            ledger,
            role: AccountingRole::ExactWithSigned64Projection,
        },
        HistoricalRow::Metering { bucket, row } => HistoricalFact::Metering { bucket, row, role },
        HistoricalRow::UsageUnit {
            bucket,
            window,
            model,
            unit,
            count,
        } => HistoricalFact::UsageUnit {
            bucket,
            window,
            model,
            unit,
            count,
            role,
        },
        HistoricalRow::MeteringUnit {
            bucket,
            key_id,
            provider,
            model,
            priced_from_ms,
            key_group_at_use,
            pricing_version,
            unit,
            count,
        } => HistoricalFact::MeteringUnit {
            bucket,
            key_id,
            provider,
            model,
            priced_from_ms,
            key_group_at_use,
            pricing_version,
            unit,
            count,
            role,
        },
        HistoricalRow::Audit(value) => HistoricalFact::Audit(value),
        HistoricalRow::Opaque { table, original } => archival(&table, &columns, original)?,
        HistoricalRow::Meta { name, value } => {
            let _ = (name, value);
            HistoricalFact::EvidenceOnly
        }
    };
    let mut group = archive::Hasher::new();
    group.update(b"sqlite.interpreted-row/1\0");
    group.update(&original.table.to_le_bytes());
    group.update(original.native_key.expose_own(owner));
    Ok(SourceChunk {
        reader: descriptor(physical)?,
        family: fact.family(),
        group: Secret::held(owned_bytes(&group.finish())),
        sequence: 0,
        complete: true,
        evidence: vec![SourceEvidence {
            table: original.table,
            native_key: original.native_key.clone(),
            value_digest: archive::digest(bytes),
        }],
        facts: vec![fact],
    })
}
fn archival<O: OwnerSeal>(
    table: &str,
    columns: &[&str],
    row: Row<'_>,
) -> Result<HistoricalFact<O>, Error> {
    let cell = |name: &str| -> Result<Cell<'_>, Error> {
        columns
            .iter()
            .position(|found| *found == name)
            .and_then(|at| row.cells().nth(at))
            .ok_or(Error::Corrupt)
    };
    let bytes = |name| -> Result<&[u8], Error> {
        match cell(name)? {
            Cell::Text(v) | Cell::Blob(v) => Ok(v),
            _ => Err(Error::Corrupt),
        }
    };
    let text = |name| -> Result<&str, Error> {
        std::str::from_utf8(bytes(name)?).map_err(|_| Error::Corrupt)
    };
    let optional = |name| -> Result<Option<String>, Error> {
        if cell(name)? == Cell::Null {
            Ok(None)
        } else {
            text(name).map(|v| Some(owned_text(v)))
        }
    };
    let timestamp = |name| -> Result<u64, Error> {
        match cell(name)? {
            Cell::Integer(v) => Ok(u64::from_le_bytes(v.to_le_bytes())),
            _ => Err(Error::Corrupt),
        }
    };
    Ok(match table {
        "schema_records" => HistoricalFact::Record {
            schema: owned_text(text("schema")?),
            key: Secret::held(owned_bytes(bytes("record_key")?)),
            value: Secret::held(owned_bytes(bytes("value")?)),
        },
        "plane_tokens" => {
            text("token")?;
            HistoricalFact::Token {
                kind: owned_text(text("kind")?),
                token: Secret::held(owned_bytes(bytes("token")?)),
                expires_at: timestamp("expires_at")?,
            }
        }
        "store_ops" => {
            let operation = bytes("op_id")?.try_into().map_err(|_| Error::Corrupt)?;
            let body = bytes("body")?;
            let answer = bytes("answer")?;
            let historical_digest = if body.len() == 64
                && body
                    .iter()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(v))
            {
                let nibble = |v| if v <= b'9' { v - b'0' } else { v - b'a' + 10 };
                let mut digest = [0; 32];
                for (slot, pair) in digest.iter_mut().zip(body.as_chunks::<2>().0) {
                    *slot = nibble(pair[0]) * 16 + nibble(pair[1]);
                }
                Some(digest)
            } else {
                None
            };
            HistoricalFact::Receipt {
                operation,
                body: Secret::held(owned_bytes(body)),
                answer: Secret::held(owned_bytes(answer)),
                recorded_at: Some(timestamp("recorded_at")?),
                expires_at_ms: None,
                historical_digest,
                completed_shape: historical_digest.is_some() && answer == b"\"Done\"",
            }
        }
        "plane_records" => {
            let id = text("id")?;
            let parent = optional("parent")?;
            let sequence = match cell("seq")? {
                Cell::Integer(value) => u64::try_from(value).map_err(|_| Error::Corrupt)?,
                _ => return Err(Error::Corrupt),
            };
            let identity = text("identity")?;
            let append = match (
                parent.as_deref() == Some(identity),
                identity == id && sequence == 0,
            ) {
                (true, true) => None,
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => return Err(Error::Corrupt),
            };
            let disposition = match text("disposition")? {
                "active" => busbar_contract::records::PlaneDisposition::Active,
                "terminal" => busbar_contract::records::PlaneDisposition::Terminal,
                _ => return Err(Error::Corrupt),
            };
            HistoricalFact::History {
                kind: owned_text(text("kind")?),
                id: owned_text(id),
                parent,
                sequence,
                timestamp: timestamp("ts")?,
                disposition,
                body: Secret::held(owned_bytes(bytes("body")?)),
                append,
            }
        }
        _ => return Err(Error::UnsupportedFormat),
    })
}

/// Empty tables still participate in physical format admission.
pub(crate) fn validate_catalogue(physical: u32, tables: &[archive::Table]) -> Result<(), Error> {
    let expected: &[&str] = match physical {
        6 => &[
            "audit_log",
            "credentials",
            "denylist",
            "keys",
            "store_meta",
            "store_revision",
            "usage_metering",
            "usage_windows",
        ],
        7..=9 => &[
            "audit_log",
            "credentials",
            "denylist",
            "keys",
            "plane_records",
            "plane_tokens",
            "schema_records",
            "store_meta",
            "store_ops",
            "store_revision",
            "usage_metering",
            "usage_metering_exact",
            "usage_metering_units",
            "usage_window_exact",
            "usage_window_units",
            "usage_windows",
        ],
        _ => return Err(Error::UnsupportedFormat),
    };
    if tables.len() != expected.len()
        || expected
            .iter()
            .any(|name| !tables.iter().any(|table| table.name == *name))
    {
        return Err(Error::UnsupportedFormat);
    }
    for (index, table) in tables.iter().enumerate() {
        if tables[..index].iter().any(|old| old.name == table.name)
            || table.columns.is_empty()
            || table.columns.len() > 64
            || table
                .columns
                .iter()
                .enumerate()
                .any(|(at, column)| table.columns[..at].contains(column))
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

#[cfg(test)]
mod catalogue_tests {
    use super::*;
    #[test]
    fn empty_unknown_or_missing_native_tables_cannot_bypass_format_admission() {
        let data: serde_json::Value = serde_json::from_slice(include_bytes!(
            "source_interpretation/fixtures/sqlite-1.5.5-rows.json"
        ))
        .unwrap();
        let mut tables = data
            .as_object()
            .unwrap()
            .keys()
            .map(|name| archive::Table {
                name: name.clone(),
                columns: vec!["native-column".into()],
                native_layout: vec![],
            })
            .collect::<Vec<_>>();
        validate_catalogue(6, &tables).unwrap();
        tables.push(archive::Table {
            name: "unknown-empty-table".into(),
            columns: vec!["native-column".into()],
            native_layout: vec![],
        });
        assert!(validate_catalogue(6, &tables).is_err());
        tables.pop();
        tables.pop();
        assert!(validate_catalogue(6, &tables).is_err());
    }
}
