// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SQLITE STORE for busbar's `kind: store` plugin family: neutral
//! read, scan and commit primitives over one local SQLite file. Domain records, arithmetic, claims, credentials and
//! retention belong to core. `open` is the store's migration (round 31): it settles the settings bag and converts a
//! busbar 1.5.5 file in place first (MIGRATE-ON-BOOT §5, `migrate.rs`), then opens the native schema; other
//! historical databases are refused.
//!
//! This crate is the LOGIC and its header ([`PLUGIN`], from `plugin!`); the dropped-in `cdylib` is the sibling
//! `busbar-store-sqlite-plugin` crate, which exports the same header as `busbar_plugin` (`export!`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cells;
/// The cold sibling of the request-path modules: failure text, outside the marker.
mod cold;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod engine;
/// The 1.5.5 upgrade: the data step.
mod migrate;
mod schema;
mod settings;

pub use door::{SqliteStore, PLUGIN};

#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod engine_tests;
#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;
#[cfg(test)]
#[path = "tests/r0_rows_corpus.rs"]
mod r0_rows_corpus;
#[cfg(test)]
#[path = "tests/r0_rows_opaque.rs"]
mod r0_rows_opaque;
#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;
