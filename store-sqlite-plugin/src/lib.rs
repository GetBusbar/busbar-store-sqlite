// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `cdylib` wrapper for the SQLite store plugin (`kind: store`, alias `sqlite`).
//! Exports `busbar_plugin` only under `dropped-in`; `export!` expands `#[unsafe(no_mangle)]` inside the SDK.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_store_sqlite::{SqliteStore, PLUGIN};

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_store_sqlite::PLUGIN);
