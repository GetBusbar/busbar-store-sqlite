// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **SQLite store as a droppable busbar plugin**: the `cdylib` a signed tarball of the store carries
//! (`kind: store`, alias `sqlite`). Build it, pack it, drop it into the engine's plugins folder, and set
//! `store: { module: sqlite, settings: {...} }`.
//!
//! The logic crate's store type and header (`busbar_store_sqlite::{SqliteStore, PLUGIN}`) are re-exported, and the
//! header is exported as this image's ONE symbol, `busbar_plugin` (`export!`). The logic crate forbids `unsafe` and exports nothing, so a build that
//! links it carries no symbol.
//!
//! This crate forbids `unsafe`: `export!`'s `#[unsafe(no_mangle)]` (UNSAFE-MIN r3.1 §4.2) is expanded from the
//! SDK's macro, so this crate writes no `unsafe` token.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_store_sqlite::{SqliteStore, PLUGIN};

// The exported header, behind `dropped-in` (the cdylib build only).
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_store_sqlite::PLUGIN);
