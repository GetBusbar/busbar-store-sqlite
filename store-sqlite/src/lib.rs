// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SQLite implementation of the primitive Store persistence contract.
//! `open` migrates a busbar 1.5.5 file in place first (MIGRATE-ON-BOOT §5, `migrate.rs`), then
//! opens the native schema; other historical databases are refused.

#![forbid(unsafe_code)]

mod legacy;
/// The 1.5.5 upgrade: the settings bag rule and the data step.
mod migrate;
mod settings;

/// The native primitive Store door, shared by linked and dropped-in installations.
pub(crate) mod v4;

/// The validated entry and generated registration descriptor.
pub use v4::{door, MACRO_DOOR};

mod source_interpretation;

// Owner-controlled source paths are consumed only by the assembled application tests.

#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod engine_tests;
#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;
#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;
