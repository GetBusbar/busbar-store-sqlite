// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE R0 ROWS (MIGRATE-ON-BOOT §4, §A4): how this store's data step hands core its 1.5.5 logical rows through
//! `IMPORT_NS`, byte for byte the IF §8.1 `CellRec` core's R0 step reads with the ordinary `scan`.
//!
//! A row is written with this store's own driver, inside its own transaction: key = the table tag (one byte)
//! followed by the row's primary-key cells; value = the row's cells in the table's fixed column order. A legacy
//! row (`R0_ROW`) carries no meaning of its own: key = the tag, the TEXT table id (the 1.5.5 table's own name), then
//! the row's primary-key cells; value = the TEXT table id, then every cell of the row in the table's column order,
//! as stored. Core's migrate gives it meaning. A cell is
//! one record: the record head (`tag` u16 = `store::tag::CELL`, `_r` u16 = 0, `len` u32), the cell head (`kind`
//! u32, `_r` u32 = 0), the tail, then zero padding to the next multiple of 8. INT: the tail is an `i64` LE; REAL:
//! the `f64` bits LE; TEXT and BLOB: the bytes; NULL: none. Values are what the 1.5.5 table holds, cell for
//! cell; the store converts, clamps and groups nothing.

use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store as wire;

/// The R0 table tags (IF §8.1 `R0_*`; SUMMARY's columns are in `migrate.rs`). This store writes no row under the
/// tags whose column order named plane meaning (1 key, 5 usage, 6 metering): those tables are legacy rows.
pub(crate) mod table {
    use super::wire;
    pub(crate) const SUMMARY: u8 = wire::R0_SUMMARY;
    pub(crate) const CREDENTIAL: u8 = wire::R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = wire::R0_REVISION;
    pub(crate) const DENY: u8 = wire::R0_DENY;
    pub(crate) const AUDIT: u8 = wire::R0_AUDIT;
    /// A legacy row: the table id, then the row's cells (E01 `R0_ROW`).
    pub(crate) const ROW: u8 = wire::R0_ROW;
    /// The head of one legacy table: its role, its key-cell count and its column names (E01 `R0_HEAD`).
    pub(crate) const HEAD: u8 = wire::R0_HEAD;
    /// The last tag.
    pub(crate) const LAST: u8 = ROW;
}

/// One cell, borrowed from the bytes it was read from.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    /// A real, by its IEEE-754 bits.
    Real(u64),
    /// UTF-8 text (checked on read).
    Text(&'a str),
    Blob(&'a [u8]),
}

/// A row's cells may hold a credential: never printed.
impl std::fmt::Debug for Cell<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Int(v) => write!(f, "Int({v})"),
            Self::Real(_) => f.write_str("Real(..)"),
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Blob(_) => f.write_str("Blob(..)"),
        }
    }
}

/// Bytes that are not a run of well-formed cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

trait CellSink {
    fn push_bytes(&mut self, bytes: &[u8]);
    fn push_zeros(&mut self, count: usize);
}

impl CellSink for Vec<u8> {
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn push_zeros(&mut self, count: usize) {
        self.resize(self.len() + count, 0);
    }
}

impl CellSink for SecureVec {
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn push_zeros(&mut self, count: usize) {
        const ZEROS: [u8; 8] = [0; 8];
        self.extend_from_slice(&ZEROS[..count]);
    }
}

fn encode_into<S: CellSink>(cells: &[Cell<'_>], out: &mut S) {
    for cell in cells {
        let scalar;
        let (kind, tail): (u32, &[u8]) = match cell {
            Cell::Null => (wire::CELL_NULL, &[]),
            Cell::Int(v) => {
                scalar = v.to_le_bytes();
                (wire::CELL_INT, &scalar[..])
            }
            Cell::Real(bits) => {
                scalar = bits.to_le_bytes();
                (wire::CELL_REAL, &scalar[..])
            }
            Cell::Text(text) => (wire::CELL_TEXT, text.as_bytes()),
            Cell::Blob(bytes) => (wire::CELL_BLOB, bytes),
        };
        let len = 8 + tail.len();
        out.push_bytes(&wire::CELL_RECORD.to_le_bytes());
        out.push_bytes(&0u16.to_le_bytes());
        out.push_bytes(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
        out.push_bytes(&kind.to_le_bytes());
        out.push_bytes(&0u32.to_le_bytes());
        out.push_bytes(tail);
        out.push_zeros((8 - len % 8) % 8);
    }
}

/// Append `cells` to `out`, each as one record.
pub(crate) fn encode(cells: &[Cell<'_>], out: &mut Vec<u8>) {
    encode_into(cells, out);
}

/// Append `cells` to `out`, wiping staged secret bytes when cleared or dropped.
pub(crate) fn encode_secure(cells: &[Cell<'_>], out: &mut SecureVec) {
    encode_into(cells, out);
}

/// An R0 key: the table `tag`, then the primary-key cells.
pub(crate) fn key(tag: u8, primary: &[Cell<'_>]) -> Vec<u8> {
    let mut out = vec![tag];
    encode(primary, &mut out);
    out
}

/// An R0 value: the row's cells in its table's order.
pub(crate) fn value(cells: &[Cell<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    encode(cells, &mut out);
    out
}

/// Visit every cell of `bytes`, which must be a whole run of well-formed cells.
///
/// # Errors
/// [`Malformed`]: a head that is not a cell's, a reserved word that is not zero, a length that does not fit,
/// non-zero padding, a non-UTF-8 text, or trailing bytes.
pub(crate) fn visit<'a>(
    mut bytes: &'a [u8],
    mut accept: impl FnMut(Cell<'a>),
) -> Result<(), Malformed> {
    while !bytes.is_empty() {
        let tag = u16::from_le_bytes(word::<2>(bytes, 0)?);
        let reserved = u16::from_le_bytes(word::<2>(bytes, 2)?);
        let len = u32::from_le_bytes(word::<4>(bytes, 4)?);
        let len = usize::try_from(len).map_err(|_| Malformed)?;
        if tag != wire::CELL_RECORD || reserved != 0 || len < 8 {
            return Err(Malformed);
        }
        let padded = len.checked_add(8 + (8 - len % 8) % 8).ok_or(Malformed)?;
        let record = bytes.get(..padded).ok_or(Malformed)?;
        let body = &record[8..8 + len];
        if record[8 + len..].iter().any(|b| *b != 0) {
            return Err(Malformed);
        }
        let kind = u32::from_le_bytes(body[..4].try_into().map_err(|_| Malformed)?);
        if body[4..8] != [0; 4] {
            return Err(Malformed);
        }
        let tail = &body[8..];
        let scalar = || -> Result<[u8; 8], Malformed> { tail.try_into().map_err(|_| Malformed) };
        accept(match kind {
            wire::CELL_NULL if tail.is_empty() => Cell::Null,
            wire::CELL_INT => Cell::Int(i64::from_le_bytes(scalar()?)),
            wire::CELL_REAL => Cell::Real(u64::from_le_bytes(scalar()?)),
            wire::CELL_TEXT => Cell::Text(std::str::from_utf8(tail).map_err(|_| Malformed)?),
            wire::CELL_BLOB => Cell::Blob(tail),
            _ => return Err(Malformed),
        });
        bytes = &bytes[padded..];
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<Cell<'_>>, Malformed> {
    let mut cells = Vec::new();
    visit(bytes, |cell| cells.push(cell))?;
    Ok(cells)
}

/// `N` bytes of `bytes` at `at`.
fn word<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Malformed> {
    bytes
        .get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(Malformed)
}

/// The table tag of an R0 key (`None` for an empty key).
pub(crate) fn tag_of(key: &[u8]) -> Option<u8> {
    key.first().copied()
}
