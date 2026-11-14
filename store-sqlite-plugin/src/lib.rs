// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **SQLite store as a droppable busbar plugin** — the `cdylib` a signed tarball of the store
//! carries (`kind: store`, alias `sqlite`). Build it, pack it, drop it into the engine's plugins
//! folder, and set `store: { module: sqlite, settings: {...} }`.
//!
//! All the store lives in the `busbar-store-sqlite` crate, including its one door
//! (`busbar_store_sqlite::door`, the primitive Store table). This crate re-exports the logic crate,
//! so the library it builds carries exactly the code a busbar build links, and exports that door as
//! `busbar_plugin_door` (`export_door!`, unconditionally) — one source, both doors (DECISIONS #2
//! rule (1)). The image carries no other export: the memory-ABI door is the only way a busbar
//! reaches this store.
//!
//! This crate is `deny`, not `forbid`: the export macro (`#[unsafe(no_mangle)]`) is the reviewed
//! exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]

pub use busbar_store_sqlite::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is an exemption.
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
#[expect(
    unsafe_code,
    reason = "the macro's #[unsafe(no_mangle)] symbol is the one exemption"
)]
mod exported {
    busbar_contract::export_door!(busbar_store_sqlite::door);
}
