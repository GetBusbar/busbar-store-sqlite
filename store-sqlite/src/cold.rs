// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the text a failure keeps, made only when
//! an op or an open fails, out of line and outside the request-path marker.

use busbar_plugin_sdk::fail::{failed, Fail};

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

/// The open's text when the host's random source fails.
#[cold]
#[inline(never)]
pub(crate) fn random_unavailable() -> String {
    String::from("STORE: the host's random source is unavailable")
}

/// The open's text when the host's SHA-256 fails.
#[cold]
#[inline(never)]
pub(crate) fn sha256_unavailable() -> String {
    String::from("STORE: the host's SHA-256 is unavailable")
}

/// The open's text when the host's SHA-256 is not 32 bytes.
#[cold]
#[inline(never)]
pub(crate) fn sha256_size() -> String {
    String::from("STORE: the host's SHA-256 is not 32 bytes")
}
