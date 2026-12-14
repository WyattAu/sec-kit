# Requirements: sec-reach

## IO lane

Declared per the io-lanes contract (2026-12-14). Lanes: `native-only`,
`io_uring`, `both` (IO behind a trait), `wasm` (pure logic, stdio, clock, fs).

| Crate | Lane | Reason |
|-------|------|--------|
| sec-reach | wasm | Pure version, set, and graph logic over caller-provided data; no OS interfaces. Both wasm targets build (build-only). |

## Measurement tier

MS-1 of the measurement standard. Tier declared per crate; every N/A item
names its reason.

| crate | tier | why | N/A items |
|-------|------|-----|-----------|
| sec-reach | T2 | security posture crate consumed by the posture tooling | MS-2 (no bench target), MS-4 (no hot allocation path), MS-5 (no iai bench), MS-6 (no service or hot path), MS-7 (library, no distributed binary), MS-11 (no rejected optimization), MS-12 (no telemetry) |

MS-3 evidence class: `recorded`. MS-8 law harness: below. MS-9 oracle:
N/A, this crate has no optimized kernel to differentially test; the version
parser and the decision procedure are covered by known-answer tests. MS-10:
no hand-transcribed numbers.

## Laws (ADR-0028 harness)

| Law | Applies | Tier |
|-----|---------|------|
| L-1 zero denominator resilience | yes: empty inventory, empty lock view, and an advisory with empty id/package all decide a defined record; nothing divides | property |
| L-2 additivity/aggregatability | yes: record merge is the documented verdict-lattice join, commutative, associative, idempotent | property |
| L-3 scale invariance | N/A: no quantity with units; versions are ordered, not scaled | N/A |
| L-4 distributional honesty | yes: every `ReachabilityRecord` carries the graph node count it was decided over, and every witness node is inside it | property |
| L-5 causal isolation | yes: toggling a declared feature of an unrelated package leaves a record identical; only the advisory's own gated feature flips it | property |
| L-9 counter delta integrity | N/A: no monotonic counters in this crate | N/A |

The remaining harness laws are N/A: this crate has no time series,
telemetry, SLIs, queue decomposition, sampling estimators, or state
machines.

## Verdict lattice

`VersionNotInLock < FeatureDisabled < DeadCode < PathAbsent < Reachable`.

A merge keeps the strongest verdict, so a reachable decision is never
hidden by an exculpating one. Among unreachable reasons the order is the
residual doubt each leaves: a version mismatch is the most decisive fact,
a missing path the least. The declaration order of `UnreachableReason` is
the lattice order, and `Verdict::rank` exposes the position.

## Wasm lane evidence

Build-only (2026-12-14):

```
cargo build -p sec-reach --target wasm32-unknown-unknown
cargo build -p sec-reach --target wasm32-wasip1
```

Both targets build. No wasm test runner is wired for this crate.
