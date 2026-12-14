# sec-kit

Static security posture plane for the WyattAu estate (ADR-0027, layers
L0/L1): deterministic graph reads over a typed trust/dependency graph.
Dynamic perimeter work stays with penthera; this kit is the static,
deterministic half.

| Crate | Concern | Depends on |
|-------|---------|------------|
| `sec-graph` | attack-path graph over CSR: minimum attack path, blast radius, privilege-escalation surface, k-core and interdependent percolation cascades | math-kit (`math-graph`) |
| `sec-inventory` | entry-point/route inventory, the unauthenticated-entry matrix, penthera report ingestion, and the exposure bridge into `sec-graph` | `sec-graph` |
| `sec-reach` | advisory-to-surface reachability decision records (the dalek-D2 analysis, formalized), one gate-able record per advisory | `sec-graph`, `sec-inventory` |

## sec-graph

`sec-graph` is the graph core of the posture plane: `TrustGraph` is a
`math_graph::CsrGraph` topology plus typed nodes (`EntryPoint`, `Service`,
`Credential`, `DataStore`, `Asset`) and typed edges (`Trust`, `Dependency`,
`Escalation`, `Network`) with positive weights.

- `min_attack_path`: weighted shortest path from entry points to assets
  (multi-source Dijkstra), catalog X-2.
- `blast_radius`: reverse reachability from a compromised node; every read
  carries its node count (catalog X-3, L-4).
- `common_cause`: reverse reachability from a failed set, the shared
  dependency failure domain (catalog X-5).
- `escalation_surface`: reachability over escalation-kind edges only
  (catalog X-4).
- `k_core` / `degeneracy` / `k_core_cascade` / `cascade_threshold`: core
  decomposition and the cascade onset threshold (catalog X-8).
- `interdependent_cascade`: Buldyrev mutual giant components across two
  coupled graphs (catalog X-7).

Evidence class: `recorded` (deterministic graph math over caller data).
No wall-clock threshold is claimed or gated.

## sec-inventory

`sec-inventory` is the entry-point layer above the graph core (ADR-0027;
catalog X-1, X-5, X-6):

- `EntryPoint` / `Inventory`: named routes with methods, declared auth,
  and source; deduplicated by normalized route+method (L-2 merge).
- `normalize_route`: canonical route identity (case, query/fragment,
  trailing slash, path parameters).
- `UnauthenticatedMatrix`: crosses entry points against an
  internet-facing predicate and flags `auth = None` surfaces as
  `Finding`s with a severity (catalog X-1).
- `PentheraReport`: ingests the documented penthera report shape; the
  published finding shape has no `method`/`auth_state`, so those default
  to `ANY`/`Unknown` unless the optional extension fields are present.
- `exposure_graph`: bridges an inventory into a `TrustGraph`
  (`EntryPoint -> Service` over `Exposure` edges) so `blast_radius` works
  over the findings.

Evidence class: `recorded` (deterministic set and matrix operations over
caller data).

## sec-reach

`sec-reach` turns the manual dalek-D2 analysis ("the vulnerable backend is
not reachable from 4.x") into decision records (ADR-0027; catalog X-6):

- `Advisory`: id (`RUSTSEC-*`), package, `VersionRange`s, title, and an
  optional declared feature gate.
- `LockView`: the build as locked and configured (package to version, plus
  explicitly declared disabled features), so `VersionNotInLock` and
  `FeatureDisabled` are machine-decidable and never guessed.
- `Surface`: the named graph surface (service segments and entry routes to
  node ids) over a `TrustGraph`.
- `evaluate`: one deterministic record per advisory; runs the shortest
  attack path from the entry points to the package node and records the
  witness (`EvidenceStep`s), the verdict, and notes. No clock is read.
- `ReachabilityRecord::merge`: the verdict lattice join
  (`VersionNotInLock < FeatureDisabled < DeadCode < PathAbsent <
  Reachable`), so a reachable decision is never hidden by an exculpating
  one.

Evidence class: `recorded` (deterministic graph reads and set operations
over caller data).

## Law harness

The applicable laws of the ADR-0028 harness are property-tested (`laws`
feature) and recorded with their tiers in each crate's `REQUIREMENTS.md`:
L-1 zero denominator resilience, L-2 merge/order independence, L-4
volume-carrying reads. `sec-graph` also exercises L-3 scale invariance;
`sec-inventory` declares L-3 N/A (no quantity with units); `sec-reach`
exercises L-5 causal isolation (an unrelated declared feature toggle
leaves a record identical). L-9 is declared N/A (no counters).

## Verification

- `cargo test --workspace --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo fmt --check`
- `cargo kani -Z unstable-options --ignore-global-asm` (from the sec-graph
  crate directory; bounded construction invariants)
- wasm lane: `cargo build -p sec-graph -p sec-inventory -p sec-reach
  --target wasm32-unknown-unknown` and `--target wasm32-wasip1` (build-only)
