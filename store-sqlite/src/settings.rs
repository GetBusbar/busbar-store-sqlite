// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! SQLite connection settings; validation never opens a database.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{refused, Fail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) db_path: String,
    pub(crate) busy_timeout_ms: u64,
}

impl Settings {
    pub(crate) fn location(&self) -> Result<crate::schema::Location, Fail> {
        crate::schema::configured_path(std::path::Path::new(&self.db_path)).map_err(|error| {
            match error {
                crate::schema::Error::Unsupported => {
                    config("db_path names an unsupported SQLite location".into())
                }
                crate::schema::Error::HardLinked => config(
                    "db_path names a database file that has more than one hard link, so another name could open it \
                     without its WAL file: remove the other links, or name a copy of the file"
                        .into(),
                ),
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

    pub(crate) fn check_location(&self) -> Result<(), Fail> {
        crate::schema::parsed_path(std::path::Path::new(&self.db_path))
            .map(drop)
            .map_err(|_| config("db_path names an unsupported SQLite location".into()))
    }
}

const DEFAULT_DB_PATH: &str = "busbar-governance.db";
const DEFAULT_BUSY_MS: u64 = 5000;
const BAD_CONFIG: &str = "invalid sqlite plugin config";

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

// Capped below core's 30 s store call deadline to leave room for busy waits plus fsync.
pub(crate) const MAX_BUSY_MS: u64 = 25_000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Settled {
    pub(crate) settings: Settings,
    pub(crate) budget: usize,
    pub(crate) canonical: Option<Vec<u8>>,
    pub(crate) lines: Vec<String>,
}

fn config(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

// Check raw token sign because `arbitrary_precision` parses `-0` as integer 0, whereas 1.5.5 treated it as float.
fn whole(token: &serde_json::value::RawValue, value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) if !token.get().starts_with('-') => n.as_u64().or_else(|| {
            // Digits alone that do not fit are a whole number above every bound.
            let digits = token.get().bytes().all(|b| b.is_ascii_digit());
            digits.then_some(u64::MAX)
        }),
        _ => None,
    }
}

// Normalizes legacy 1.5.x config bags (clamping `busy_timeout_ms`, dropping unknown keys); returns `canonical: None`
// when already canonical so re-opening the settled bag is a fixed point.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    // Keep raw tokens so `whole` sees written signs; BTreeMap sorts keys and retains last value on duplicates.
    let bag: Option<BTreeMap<String, &serde_json::value::RawValue>> =
        if bytes.trim_ascii().is_empty() {
            None
        } else {
            match serde_json::from_slice(bytes) {
                Ok(bag) => bag,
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
    // Converted 1.5.x bags drop sub-`max_out` budgets so upgrades always open; current bags are refused by `budget_floor`.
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

// Refuse budgets below `max_out`: core sizes commits up to `max_out`, so a smaller budget would reject valid commits.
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
