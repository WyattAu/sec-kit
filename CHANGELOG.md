# Changelog

All notable changes to this project are documented here. Format:
[Keep a Changelog](https://keepachangelog.com/); versions follow
[semver](https://semver.org).

## [Unreleased]

### Added

- `sec-reach` (ADR-0027, layer L1): advisory-to-surface reachability
  decision records, formalizing the manual dalek-D2 analysis per advisory
  (catalog X-6). `Advisory` (RUSTSEC id, package, version ranges, title,
  optional declared feature gate), `LockView` (package versions plus
  explicitly declared disabled features), `Surface` (named graph nodes),
  `evaluate` (shortest-path witness or a recorded unreachable reason), and
  the verdict lattice join (`VersionNotInLock < FeatureDisabled <
  DeadCode < PathAbsent < Reachable`). Law harness for L-1, L-2, L-4, L-5;
  wasm lane builds both targets (build-only).
- `sec-inventory` (ADR-0027, layer L1): entry-point/route inventory with
  route+method dedupe and L-2 merge; canonical route normalization;
  the unauthenticated-entry matrix (catalog X-1) flagging internet-facing
  entries that declare no auth; penthera report ingestion (documented
  `findings` shape, optional `method`/`auth_state`/`evidence` extensions);
  and the exposure bridge into `sec-graph` (`EntryPoint -> Service` over
  `Exposure` edges) so blast radius covers the inventory. Law harness for
  L-1, L-2, L-4 plus the matrix property that `Required` auth is never
  flagged; wasm lane builds both targets (build-only).
- `sec-graph`: `EdgeKind::Exposure` for the inventory bridge.

## [0.1.0] - 2026-12-13

### Added

- Workspace founded (ADR-0027): `sec-kit`, static security posture plane,
  layer L0.
- `sec-graph`: typed trust/dependency graphs over the `math-graph` CSR
  (`TrustGraph`, `NodeKind`, `EdgeKind`, `TypedEdge`) with validated
  construction and metadata aligned to the CSR target order.
- `min_attack_path`: weighted multi-source Dijkstra from entry points to
  assets (catalog X-2).
- `blast_radius` / `common_cause`: reverse reachability reads carrying
  their node counts (catalog X-3, X-5; L-4).
- `escalation_surface`: escalation-kind reachability (catalog X-4).
- `k_core` / `degeneracy` / `k_core_cascade` / `cascade_threshold`: core
  decomposition and cascade onset (catalog X-8).
- `interdependent_cascade`: two-layer Buldyrev mutual giant components
  (catalog X-7).
- Law harness (MS-8) property tests for L-1, L-2, L-3, L-4 in
  `crates/sec-graph/src/laws.rs`; Kani construction invariants in
  `crates/sec-graph/src/verify.rs`; naive forever-oracle in
  `crates/sec-graph/src/oracle.rs` with differential tests.
