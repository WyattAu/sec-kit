# sec-kit

Static security posture plane for the WyattAu estate (ADR-0027, layer L0):
deterministic graph reads over a typed trust/dependency graph. Dynamic
perimeter work stays with penthera; this kit is the static, deterministic
half.

| Crate | Concern | Depends on |
|-------|---------|------------|
| `sec-graph` | attack-path graph over CSR: minimum attack path, blast radius, privilege-escalation surface, k-core and interdependent percolation cascades | math-kit (`math-graph`) |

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

## Law harness

The applicable laws of the ADR-0028 harness are property-tested (`laws`
feature) and recorded with their tiers in
[`crates/sec-graph/REQUIREMENTS.md`](crates/sec-graph/REQUIREMENTS.md):
L-1 zero denominator resilience, L-2 merge/order independence, L-3 scale
invariance, L-4 node-count carrying reads. L-9 is declared N/A (no
counters).

## Verification

- `cargo test --workspace --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo fmt --check`
- `cargo kani -Z unstable-options --ignore-global-asm` (from the crate
  directory; bounded construction invariants)
- wasm lane: `cargo build -p sec-graph --target wasm32-unknown-unknown` and
  `--target wasm32-wasip1` (build-only)
