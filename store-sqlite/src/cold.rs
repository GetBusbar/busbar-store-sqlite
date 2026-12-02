// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the text a failure keeps, made only when
//! an op or an open fails, out of line and outside the request-path marker.

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};

/// A SQLite error as FAILED: BUSY or LOCKED is contention (F_BUSY), anything else the backend being unavailable.
/// SQLite's own text (it names a cause and at most a table or column, never a stored value) is the diagnostic.
#[cold]
#[inline(never)]
pub(crate) fn db(e: rusqlite::Error) -> Fail {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    let code = match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => failed::F_BUSY,
        _ => failed::F_UNAVAILABLE,
    };
    Fail::failed_because(code, format!("sqlite: {e}"))
}

/// The failure of creating the database file.
#[cold]
#[inline(never)]
pub(crate) fn create_failed(error: &std::io::Error) -> Fail {
    Fail::failed_because(
        failed::F_UNAVAILABLE,
        format!("the SQLite file could not be created: {error}"),
    )
}

/// The open's refusal text when the migration gate declines.
#[cold]
#[inline(never)]
pub(crate) fn config_text(text: &str) -> String {
    format!("CONFIG: {text}")
}

/// A fresh nonzero 16-byte identity from the host's random source (open-time only).
#[cold]
#[inline(never)]
pub(crate) fn entropy(h: &impl HostExt) -> Result<[u8; 16], String> {
    loop {
        let id = h
            .random::<16>()
            .map_err(|_| "STORE: the host's random source is unavailable".to_owned())?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// One link of the migration's SHA-256 chain: the digest of `prev`, then the length-prefixed `key` and `value`
/// (open-time only).
#[cold]
#[inline(never)]
pub(crate) fn chain(
    h: &impl HostExt,
    prev: &[u8; 32],
    key: &[u8],
    value: &[u8],
) -> Result<[u8; 32], String> {
    let mut bytes = Vec::with_capacity(prev.len() + 16 + key.len() + value.len());
    bytes.extend_from_slice(prev);
    for part in [key, value] {
        bytes.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, &bytes, &mut digest)
        .map_err(|_| "STORE: the host's SHA-256 is unavailable".to_owned())?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| "STORE: the host's SHA-256 is not 32 bytes".to_owned())
}
