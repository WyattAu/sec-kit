# Requirements: sec-kit

## IO lane

Declared per the io-lanes contract (2026-12-13). Lanes: `native-only`,
`io_uring`, `both` (IO behind a trait), `wasm` (pure logic, stdio, clock, fs).

| Crate | Lane | Reason |
|-------|------|--------|
| sec-graph | wasm | Pure graph logic over caller-provided data; no OS interfaces. Both wasm targets build (build-only). |

## Measurement tier

MS-1 of the measurement standard. Tier declared per crate; every N/A item
names its reason.

| crate | tier | why | N/A items |
|-------|------|-----|-----------|
| sec-graph | T2 | security posture crate consumed by sec-inventory and sec-reach | MS-2 (no bench target), MS-4 (no hot allocation path; L0 leaf forbids estate deps beyond math-kit), MS-5 (no iai bench), MS-6 (no service or hot path), MS-7 (library, no distributed binary), MS-11 (no rejected optimization), MS-12 (no telemetry) |

MS-3 evidence class: `recorded`. MS-8 law harness: below. MS-9 oracle:
`src/oracle.rs` with differential tests. MS-10: no hand-transcribed numbers.

## Laws (ADR-0028 harness)

| Law | Applies | Tier |
|-----|---------|------|
| L-1 zero denominator resilience | yes: `Reach::fraction` returns `None` when a read covers zero nodes; edgeless-graph reads are defined | property |
| L-2 additivity/aggregatability | yes: disjoint union is the identity for reads; edge order is irrelevant | property |
| L-3 scale invariance | yes: scaling edge weights scales attack-path cost and preserves the path | property |
| L-4 distributional honesty | yes: every read (`Reach`, `Cascade`, `AttackPath`) carries the node count it was computed over | construction |
| L-9 counter delta integrity | N/A: no monotonic counters in this crate | N/A |

The remaining harness laws are N/A: this crate has no time series,
telemetry, SLIs, queue decomposition, sampling estimators, or state
machines. L-5 causal isolation is exercised by the edge-order permutation
law (an unrelated edge change leaves every read unchanged).

## Kani

Bounded construction invariants (`src/verify.rs`): metadata alignment,
per-kind and per-weight conservation, row-length consistency, and the
refusal contract (first out-of-range endpoint, `Empty`, `ZeroWeight`).
Algorithm contracts stay at the property tier (differential against the
naive oracle); BFS and heap traversal over `Vec` are pathological for CBMC
symex, the same recorded non-convergence as math-kit's reachability
harness.

Measured 2026-12-13 with cargo-kani 0.67.0:
`cargo kani -Z unstable-options --ignore-global-asm` gave 2 successful
harnesses, 0 failures, 1525 checks, 6 unreachable, 108.9 s verification
time. Bounds: n = 2 nodes, 2 edges, `#[kani::unwind(8)]`.
