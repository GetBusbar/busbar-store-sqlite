// SPDX-License-Identifier: Apache-2.0
//! SQLite connection settings; validation never opens a database.

use std::collections::BTreeMap;

use busbar_plugin_abi::fail::{refused, Fail};

/// The operator's settings, parsed and nothing more: validation runs this alone, before any database is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The database file (or an in-memory spelling).
    pub db_path: String,
    /// SQLite's busy timeout, in ms; never negative, at most [`MAX_BUSY_MS`].
    pub busy_timeout_ms: i64,
}

/// Every top-level setting the parser accepts; any other key is refused, naming these.
const ACCEPTED: [&str; 2] = ["db_path", "busy_timeout_ms"];

impl Settings {
    /// Parse the section's JSON without opening a database.
    ///
    /// # Errors
    /// The refusal text for invalid settings.
    pub fn parse(cfg: &str) -> Result<Self, String> {
        const BAD: &str = "invalid sqlite plugin config";
        let v: serde_json::Value = if cfg.trim().is_empty() {
            serde_json::Value::Object(Default::default())
        } else {
            serde_json::from_str(cfg).map_err(|e| format!("{BAD}: {e}"))?
        };
        let v = match v {
            serde_json::Value::Null => serde_json::Value::Object(Default::default()),
            serde_json::Value::Object(_) => v,
            other => {
                return Err(format!(
                    "{BAD}: expected a JSON object, got {}",
                    json_type(&other)
                ));
            }
        };

        if let Some(unknown) = v
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .find(|k| !ACCEPTED.contains(&k.as_str()))
        {
            return Err(format!(
                "{BAD}: unknown setting `{unknown}` (accepted: {})",
                ACCEPTED.join(", ")
            ));
        }
        let path = match v.get("db_path") {
            None | Some(serde_json::Value::Null) => "busbar-governance.db".to_owned(),
            Some(serde_json::Value::String(s)) if s.trim().is_empty() => {
                return Err(format!(
                    "{BAD}: `db_path` must not be empty or blank (omit it for the default \
                     `busbar-governance.db`, or name a file, or `:memory:`)"
                ));
            }
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(other) => {
                return Err(format!(
                    "{BAD}: `db_path` must be a string, got {}",
                    json_type(other)
                ));
            }
        };
        let busy_timeout_ms = match v.get("busy_timeout_ms") {
            None | Some(serde_json::Value::Null) => 5000,
            Some(serde_json::Value::Number(n)) if n.is_i64() || n.is_u64() => {
                let ms = n
                    .as_i64()
                    .ok_or_else(|| format!("{BAD}: `busy_timeout_ms` out of range, got {n}"))?;

                if ms < 0 {
                    return Err(format!(
                        "{BAD}: `busy_timeout_ms` must not be negative, got {ms}"
                    ));
                }
                if u64::try_from(ms).unwrap_or(0) > MAX_BUSY_MS {
                    return Err(format!(
                        "{BAD}: `busy_timeout_ms` must be at most {MAX_BUSY_MS}, got {ms}"
                    ));
                }
                ms
            }
            Some(serde_json::Value::Number(_)) => {
                return Err(format!(
                    "{BAD}: `busy_timeout_ms` must be a whole number of milliseconds, got a \
                     fractional or exponent number"
                ));
            }
            Some(other) => {
                return Err(format!(
                    "{BAD}: `busy_timeout_ms` must be an integer, got {}",
                    json_type(other)
                ));
            }
        };
        Ok(Self {
            db_path: path,
            busy_timeout_ms,
        })
    }
}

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
    /// One line per conversion (the key's name, never a value).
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
/// [`MAX_BUSY_MS`], with a line); 1.6 adds `input_budget_bytes`. Every other key is dropped with one line naming it.
/// A canonical bag answers `canonical: None`, so a second `open` of the returned CONFIG is a fixed point.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a bag that is not an object, or a kept setting that is not valid.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let defaults = |text: &str| -> Result<Settled, Fail> {
        Ok(Settled {
            settings: Settings::parse(text).map_err(config)?,
            budget: usize::MAX,
            canonical: None,
            lines: Vec::new(),
        })
    };
    if bytes.trim_ascii().is_empty() {
        return defaults("{}");
    }
    // Each value is kept as its token so `whole` sees the sign as written; keys sort and a repeated key keeps its
    // last value, as a JSON object map does.
    let bag: Option<BTreeMap<String, &serde_json::value::RawValue>> =
        match serde_json::from_slice(bytes) {
            Ok(bag) => bag,
            // Not an object (or not JSON): name what it is. Reached only on a refusal.
            Err(e) => {
                return Err(config(
                    match serde_json::from_slice::<serde_json::Value>(bytes) {
                        Ok(other) if !other.is_object() => format!(
                            "invalid sqlite plugin config: expected a JSON object, got {}",
                            json_type(&other)
                        ),
                        _ => format!("invalid sqlite plugin config: {e}"),
                    },
                ))
            }
        };
    let Some(bag) = bag else {
        return defaults("{}");
    };
    let (mut kept, mut lines) = (serde_json::Map::new(), Vec::new());
    for (key, token) in bag {
        let value: serde_json::Value = serde_json::from_str(token.get())
            .map_err(|e| config(format!("invalid sqlite plugin config: {e}")))?;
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
            ("license_key", _) => (None, Some("Removed obsolete license_key; SQLite does not use this setting.".into())),
            _ => (None, Some(format!("Removed {key}: busbar 1.5.5's SQLite store did not use this setting."))),
        };
        lines.extend(line);
        if let Some(value) = keep {
            kept.insert(key, value);
        }
    }
    let budget = match kept.get("input_budget_bytes") {
        None => usize::MAX,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| config("input_budget_bytes must be a positive integer".into()))?,
    };
    let mut own = kept.clone();
    own.remove("input_budget_bytes");
    let settings = Settings::parse(&serde_json::Value::Object(own).to_string()).map_err(config)?;
    let canonical = if lines.is_empty() {
        None
    } else {
        Some(
            serde_json::to_vec(&serde_json::Value::Object(kept))
                .map_err(|e| config(format!("invalid sqlite plugin config: {e}")))?,
        )
    };
    Ok(Settled {
        settings,
        budget,
        canonical,
        lines,
    })
}
