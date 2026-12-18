// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the text a failure keeps, made only when
//! an op or an open fails, out of line and outside the request-path marker.

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;

/// A SQLite error as FAILED: BUSY or LOCKED is contention (F_BUSY), TooBig is F_LIMIT,
/// DatabaseCorrupt or ConstraintViolation is F_INTERNAL, and anything else is F_UNAVAILABLE.
/// SQLite's own text (it names a cause and at most a table or column, never a stored value) is the diagnostic.
#[cold]
#[inline(never)]
pub(crate) fn db(e: rusqlite::Error) -> Fail {
    use rusqlite::ErrorCode::{
        ConstraintViolation, DatabaseBusy, DatabaseCorrupt, DatabaseLocked, TooBig,
    };
    let code = match e.sqlite_error_code() {
        Some(DatabaseBusy | DatabaseLocked) => failed::F_BUSY,
        Some(TooBig) => failed::F_LIMIT,
        Some(DatabaseCorrupt | ConstraintViolation) => failed::F_INTERNAL,
        _ => failed::F_UNAVAILABLE,
    };
    Fail::failed_because(code, format!("sqlite: {e}"))
}

/// The failure of creating the database file.
#[cfg(unix)]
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

/// The open's failure text when a host service is unavailable.
#[cold]
#[inline(never)]
pub(crate) fn store_text(text: &str) -> String {
    format!("STORE: {text}")
}

/// One draw from the host's random source (open-time only); the caller rejects an all-zero identity.
#[cold]
#[inline(never)]
pub(crate) fn random16(h: &impl HostExt) -> Result<[u8; 16], String> {
    h.random::<16>()
        .map_err(|_| store_text("the host's random source is unavailable"))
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
    let cap = prev
        .len()
        .saturating_add(16)
        .saturating_add(key.len())
        .saturating_add(value.len());
    let mut bytes = SecureVec::with_capacity(cap)
        .map_err(|_| "STORE: migration digest staging exceeded memory".to_owned())?;
    let key_len = u64::try_from(key.len()).unwrap_or(u64::MAX).to_le_bytes();
    let value_len = u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes();
    for chunk in [prev.as_slice(), &key_len, key, &value_len, value] {
        bytes
            .extend(chunk)
            .map_err(|_| "STORE: migration digest staging exceeded memory".to_owned())?;
    }
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, &bytes, &mut digest)
        .map_err(|_| "STORE: the host's SHA-256 is unavailable".to_owned())?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| "STORE: the host's SHA-256 is not 32 bytes".to_owned())
}
