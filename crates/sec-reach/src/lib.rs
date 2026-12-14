//! Advisory-to-surface reachability decision records for the security
//! posture plane (ADR-0027, layer L1; catalog X-6).
//!
//! Catalog X-6 flags runtime-reachable vulnerability analysis as needing a
//! call graph or eBPF investment. Until that exists, this crate formalizes
//! the manual dalek-D2 analysis ("the vulnerable backend is not reachable
//! from 4.x") as a deterministic, gate-able decision record per advisory:
//!
//! - [`Advisory`]: the vulnerability ([`VersionRange`]s, package, title,
//!   optional feature gate).
//! - [`LockView`]: the build as locked and configured (package versions,
//!   declared disabled features), so version and feature verdicts are
//!   machine-decidable and never guessed.
//! - [`Surface`]: the named graph surface (entry routes and services to
//!   node ids) over a [`sec_graph::TrustGraph`].
//! - [`evaluate`]: one deterministic decision per advisory, recording the
//!   verdict, the shortest-path witness, and the notes it was decided on.
//! - [`ReachabilityRecord::merge`]: the verdict lattice join, so records
//!   from several evaluations combine without hiding a reachable verdict.
//!
//! Evidence class: `recorded` (deterministic graph reads and set
//! operations over caller data; no clock, no environment). Hot path
//! contract: no panics, no syscalls, `no_std`; allocation only in
//! constructors and returned values.
#![no_std]

extern crate alloc;

pub mod advisory;
pub mod evaluate;
pub mod lock;
pub mod record;
pub mod surface;

/// The law harnesses (ADR-0028 harness), behind the `laws` feature.
#[cfg(feature = "laws")]
pub mod laws;

pub use advisory::{Advisory, Version, VersionRange};
pub use evaluate::evaluate;
pub use lock::LockView;
pub use record::{EvidenceStep, ReachabilityRecord, UnreachableReason, Verdict};
pub use surface::Surface;
