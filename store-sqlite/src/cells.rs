// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R0 cell encoding for handing 1.5.5 logical rows to core via `IMPORT_NS`.
//! Each cell is a length-prefixed, 8-byte-padded record (`CELL_RECORD`, kind, little-endian payload).

use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store as wire;

pub(crate) mod table {
    use super::wire;
    pub(crate) const SUMMARY: u8 = wire::R0_SUMMARY;
    pub(crate) const CREDENTIAL: u8 = wire::R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = wire::R0_REVISION;
    pub(crate) const DENY: u8 = wire::R0_DENY;
    pub(crate) const AUDIT: u8 = wire::R0_AUDIT;
    pub(crate) const ROW: u8 = wire::R0_ROW;
    pub(crate) const HEAD: u8 = wire::R0_HEAD;
    pub(crate) const LAST: u8 = ROW;
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    Real(u64),
    Text(&'a str),
    Blob(&'a [u8]),
}

// Cells may hold credentials; redact non-integer values.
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

pub(crate) fn encode(cells: &[Cell<'_>], out: &mut Vec<u8>) {
    encode_into(cells, out);
}

pub(crate) fn encode_secure(cells: &[Cell<'_>], out: &mut SecureVec) {
    encode_into(cells, out);
}

pub(crate) fn key(tag: u8, primary: &[Cell<'_>]) -> Vec<u8> {
    let mut out = vec![tag];
    encode(primary, &mut out);
    out
}

pub(crate) fn value(cells: &[Cell<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    encode(cells, &mut out);
    out
}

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

fn word<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Malformed> {
    bytes
        .get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(Malformed)
}

pub(crate) fn tag_of(key: &[u8]) -> Option<u8> {
    key.first().copied()
}
