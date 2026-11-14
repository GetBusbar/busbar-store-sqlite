// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SQLite implementation of the primitive Store persistence contract.
//! Normal opens use the native schema and refuse historical databases.
//! Native preparation freezes supported historical sources before automatic import.

#![forbid(unsafe_code)]

mod legacy;
mod settings;

/// The native primitive Store door, shared by linked and dropped-in installations.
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
pub(crate) mod v4;

/// The validated entry and generated registration descriptor.
pub use v4::{door, MACRO_DOOR};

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
mod source_interpretation;

// Owner-controlled source paths are consumed only by the assembled application tests.
