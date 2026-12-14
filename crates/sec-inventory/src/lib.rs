//! Entry-point and route inventory for the security posture plane
//! (ADR-0027; catalog X-1, X-5, X-6).
//!
//! The crate has three concerns:
//!
//! - [`Inventory`]: entry points (`EntryPoint`) deduplicated by normalized
//!   route and HTTP method.
//! - [`UnauthenticatedMatrix`]: the X-1 cross of internet-facing entry
//!   points against declared authentication, flagging unauthenticated
//!   surfaces as [`Finding`]s with a [`Severity`].
//! - [`PentheraReport`]: ingestion of penthera scan reports, plus
//!   [`exposure_graph`], which bridges an inventory into a
//!   [`sec_graph::TrustGraph`] so blast-radius reads work over it.
//!
//! # Penthera report shape
//!
//! The published penthera report (the skill's `validate-report.mjs` and
//! `references/reporting.md`) is a JSON object with a `timestamp` string
//! and a `findings` array whose entries carry `severity`, `title`,
//! `description`, `url`, `category`, `source`, and `wstg`. That
//! documented finding shape has **no** `method` or `auth_state` field, so
//! ingestion defaults them to [`Method::Any`] and [`AuthKind::Unknown`]
//! and never invents an unauthenticated verdict from an absent field.
//! This crate additionally accepts the optional extension fields
//! `method`, `auth_state`, and `evidence` when a producer supplies them:
//!
//! ```json
//! {
//!   "timestamp": "2026-12-14T00:00:00Z",
//!   "findings": [
//!     {
//!       "url": "https://api.example.com/admin/users/42",
//!       "method": "GET",
//!       "auth_state": "none",
//!       "severity": "high",
//!       "evidence": "200 OK without credentials",
//!       "title": "unauthenticated admin surface"
//!     }
//!   ]
//! }
//! ```
//!
//! Unknown fields are ignored; `timestamp` is accepted and not retained.
//!
//! Evidence class: `recorded` (deterministic set and matrix operations
//! over caller data). Hot path contract: no panics, no syscalls,
//! `no_std`; allocation only in constructors and returned values.
#![no_std]

extern crate alloc;

pub mod bridge;
pub mod inventory;
pub mod matrix;
pub mod penthera;
pub mod route;

/// The law harnesses (ADR-0028 harness), behind the `laws` feature.
#[cfg(feature = "laws")]
pub mod laws;

pub use bridge::{ExposureGraph, exposure_graph};
pub use inventory::{AuthKind, EntryPoint, Inventory, Method, SourceKind};
pub use matrix::{Finding, MatrixRow, Severity, UnauthenticatedMatrix};
pub use penthera::{ParseError, PentheraFinding, PentheraReport};
pub use route::normalize_route;
