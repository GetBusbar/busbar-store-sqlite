// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! SQLite connection settings; validation never opens a database.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{refused, Fail};

/// The operator's settings, parsed and nothing more: validation runs this alone, before any database is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    /// The database file (or an in-memory spelling).
    pub(crate) db_path: String,
    /// SQLite's busy timeout, in ms; never negative, at most [`MAX_BUSY_MS`].
    pub(crate) busy_timeout_ms: u64,
}

impl Settings {
    pub(crate) fn location(&self) -> Result<crate::schema::Location, Fail> {
        crate::schema::configured_path(std::path::Path::new(&self.db_path)).map_err(|error| {
            match error {
                crate::schema::Error::Unsupported => {
                    config("db_path names an unsupported SQLite location".into())
                }
                crate::schema::Error::Unavailable(detail) | crate::schema::Error::Busy(detail) => {
                    Fail::failed_because(
                        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                        format!(
                            "db_path names a file or directory that could not be resolved: {detail}"
                        ),
                    )
                }
                _ => Fail::failed_because(
                    busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                    "db_path names a file or directory that could not be resolved",
                ),
            }
        })
    }

    /// The spelling of `db_path` alone, with no file-system access (`check`): a location `open` refuses as unsupported
    /// is refused here with the same text; resolving it is `open`'s.
    pub(crate) fn check_location(&self) -> Result<(), Fail> {
        crate::schema::parsed_path(std::path::Path::new(&self.db_path))
            .map(drop)
            .map_err(|_| config("db_path names an unsupported SQLite location".into()))
    }
}

const DEFAULT_DB_PATH: &str = "busbar-governance.db";
const DEFAULT_BUSY_MS: u64 = 5000;
const BAD_CONFIG: &str = "invalid sqlite plugin config";

/// The JSON type a refusal names in place of the value.
fn json_type(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

/// The largest busy timeout this store honors, in ms: under core's 30 s store call budget (submit_watched), with room for more than one busy wait plus an fsync.
/// 1.5.x accepted up to 2^31 ms; `settle` clamps an older bag to this and says so.
pub(crate) const MAX_BUSY_MS: u64 = 25_000;

/// What `open` learned from the bag.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Settled {
    pub(crate) settings: Settings,
    /// The most request bytes one entry accepts; `usize::MAX` = host admission only.
    pub(crate) budget: usize,
    /// The canonical bag, when the bag held anything the store converts or drops; `None` = it was canonical.
    pub(crate) canonical: Option<Vec<u8>>,
    /// One WARN line per conversion (names each dropped or clamped key, and for numeric adjustments only the bound or integer size, never arbitrary values).
    pub(crate) lines: Vec<String>,
}

fn config(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The typed reading v1.0.6 kept a number by: an unsigned whole number. A token written with a sign is not one,
/// `-0` included. The sign is read from the token as written (`token`), never from the parsed value: a JSON stack
/// that keeps exact numbers (`arbitrary_precision`) parses `-0` to the integer 0 and drops its sign; 1.5.5 read
/// it as a float and used its default.
fn whole(token: &serde_json::value::RawValue, value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) if !token.get().starts_with('-') => n.as_u64(),
        _ => None,
    }
}

/// THE SETTINGS BAG RULE (round 31: `open` and `check` convert, on every load path). From 1.5.5 the bag keeps what
/// store-sqlite v1.0.6 read: `db_path`, and `busy_timeout_ms` when its typed reading is a whole number (clamped to
/// [`MAX_BUSY_MS`], with a line); 1.6 adds `input_budget_bytes`. Every other key is dropped with one line naming it, and
/// a converted (1.5.x) bag's `input_budget_bytes` under `max_out` is dropped with its line, so it always opens (u1).
/// A canonical bag answers `canonical: None`, so a second `open` of the returned CONFIG is a fixed point.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a bag that is not an object, or a kept setting that is not valid.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    // Each value is kept as its token so `whole` sees the sign as written; keys sort and a repeated key keeps its
    // last value, as a JSON object map does.
    let bag: Option<BTreeMap<String, &serde_json::value::RawValue>> =
        if bytes.trim_ascii().is_empty() {
            None
        } else {
            match serde_json::from_slice(bytes) {
                Ok(bag) => bag,
                // Not an object (or not JSON): name what it is. Reached only on a refusal.
                Err(e) => {
                    return Err(config(
                        match serde_json::from_slice::<serde_json::Value>(bytes) {
                            Ok(other) if !other.is_object() => format!(
                                "{BAD_CONFIG}: expected a JSON object, got {}",
                                json_type(&other)
                            ),
                            _ => format!("{BAD_CONFIG}: {e}"),
                        },
                    ))
                }
            }
        };
    let (mut kept, mut lines) = (serde_json::Map::new(), Vec::new());
    for (key, token) in bag.unwrap_or_default() {
        let value: serde_json::Value =
            serde_json::from_str(token.get()).map_err(|e| config(format!("{BAD_CONFIG}: {e}")))?;
        let (keep, line) = match (key.as_str(), whole(token, &value)) {
            ("db_path", _) => (Some(value), None),
            ("input_budget_bytes", _) => (Some(value), None),
            ("busy_timeout_ms", Some(0..=MAX_BUSY_MS)) => (Some(value), None),
            ("busy_timeout_ms", Some(_)) => (
                Some(MAX_BUSY_MS.into()),
                Some(format!("Set busy_timeout_ms to {MAX_BUSY_MS}, the largest busy timeout this store honors.")),
            ),
            ("busy_timeout_ms", None) if value.is_null() => (Some(value), None),
            ("busy_timeout_ms", None) => (
                None,
                Some("Removed busy_timeout_ms: busbar 1.5.5 did not read it as a whole number of milliseconds and used its default.".into()),
            ),
            _ => (None, Some(format!("Removed {key}: busbar 1.5.5's SQLite store did not use this setting."))),
        };
        lines.extend(line);
        if let Some(value) = keep {
            kept.insert(key, value);
        }
    }
    let mut budget = match kept.get("input_budget_bytes") {
        None => usize::MAX,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| config("input_budget_bytes must be a positive integer".into()))?,
    };
    // u1 (designer 1, STORE-ATOMIC-POINTS): a bag `settle` converts is a 1.5.x bag. Its budget under `max_out` is
    // dropped with its line, so an upgraded config always opens; a current bag keeps what it says and
    // `budget_floor` refuses it.
    let max_out = crate::engine::OUT_MAX;
    if !lines.is_empty() && budget < max_out {
        kept.remove("input_budget_bytes");
        lines.push(format!(
            "Removed input_budget_bytes: {budget} is below this store's max_out {max_out}, so the upgraded bag keeps \
             no input budget."
        ));
        budget = usize::MAX;
    }
    let canonical = if lines.is_empty() {
        None
    } else {
        Some(serde_json::to_vec(&kept).map_err(|e| config(format!("{BAD_CONFIG}: {e}")))?)
    };
    let db_path = match kept.remove("db_path") {
        None | Some(serde_json::Value::Null) => DEFAULT_DB_PATH.to_owned(),
        Some(serde_json::Value::String(path)) if path.trim().is_empty() => {
            return Err(config(format!(
                "{BAD_CONFIG}: `db_path` must not be empty or blank (omit it for the default \
                `{DEFAULT_DB_PATH}`, or name a file, or `:memory:`)"
            )));
        }
        Some(serde_json::Value::String(path)) => path,
        Some(other) => {
            return Err(config(format!(
                "{BAD_CONFIG}: `db_path` must be a string, got {}",
                json_type(&other)
            )))
        }
    };
    let busy_timeout_ms = kept
        .get("busy_timeout_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_BUSY_MS);
    Ok(Settled {
        settings: Settings {
            db_path,
            busy_timeout_ms,
        },
        budget,
        canonical,
        lines,
    })
}

/// B1 (STORE-ATOMIC, lane 1A): the store's declared `max_out` is the ONE commit bound core sizes a commit by
/// (row 12b, S5 (a)), so an instance input budget under it would refuse, R_INVALID for ever, a commit core is
/// entitled to send: `open` refuses such a budget, naming both numbers. No budget (`usize::MAX`) is above it.
///
/// # Errors
/// REFUSED R_CONFIG: a budget below `max_out`.
pub(crate) fn budget_floor(budget: usize) -> Result<(), Fail> {
    let max_out = crate::engine::OUT_MAX;
    if budget < max_out {
        return Err(config(format!(
            "input_budget_bytes {budget} is below this store's max_out {max_out}: core sizes one commit up to \
             max_out, so a smaller input budget would refuse it; set input_budget_bytes to at least {max_out} or omit it"
        )));
    }
    Ok(())
}
