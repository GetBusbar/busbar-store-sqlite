// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SQLite implementation of the busbar `kind: store` plugin: neutral read, scan, and commit primitives over a local
//! SQLite file. `open` settles config, migrates busbar 1.5.5 files in place, and opens the native schema.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cells;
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
