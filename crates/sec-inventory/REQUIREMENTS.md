# Requirements: sec-inventory

## IO lane

Declared per the io-lanes contract (2026-12-14). Lanes: `native-only`,
`io_uring`, `both` (IO behind a trait), `wasm` (pure logic, stdio, clock, fs).

| Crate | Lane | Reason |
|-------|------|--------|
| sec-inventory | wasm | Pure set, string, and JSON logic over caller-provided data; no OS interfaces. Both wasm targets build (build-only). |

## Measurement tier

MS-1 of the measurement standard. Tier declared per crate; every N/A item
names its reason.

| crate | tier | why | N/A items |
|-------|------|-----|-----------|
| sec-inventory | T2 | security posture crate consumed by the posture tooling | MS-2 (no bench target), MS-4 (no hot allocation path), MS-5 (no iai bench), MS-6 (no service or hot path), MS-7 (library, no distributed binary), MS-11 (no rejected optimization), MS-12 (no telemetry) |

MS-3 evidence class: `recorded`. MS-8 law harness: below. MS-9 oracle:
N/A, this crate has no optimized kernel to differentially test; the parser
and normalizer are covered by known-answer and malformed-input tests.
MS-10: no hand-transcribed numbers.

## Laws (ADR-0028 harness)

| Law | Applies | Tier |
|-----|---------|------|
| L-1 zero denominator resilience | yes: the empty inventory has defined reads and `finding_fraction` returns `None`; duplicate routes collapse | property |
| L-2 additivity/aggregatability | yes: inventory merge is the commutative, idempotent union; matrix counts are the row sums | property |
| L-3 scale invariance | N/A: no quantity with units; route normalization is idempotent, not scale-bearing | N/A |
| L-4 distributional honesty | yes: `Inventory::method_count`, the matrix counts and fraction, and every bridged `Reach` carry their volume | property |
| L-9 counter delta integrity | N/A: no monotonic counters in this crate | N/A |

The remaining harness laws are N/A: this crate has no time series,
telemetry, SLIs, queue decomposition, sampling estimators, or state
machines.

Additional matrix law: an entry declaring `AuthKind::Required` is never
flagged, and a row is flagged exactly when it is internet-facing and
declares `AuthKind::None`.

## Penthera schema decision

The published penthera report (skill `validate-report.mjs` and
`references/reporting.md`) documents `timestamp` plus
`findings[] = {severity, title, description, url, category, source, wstg}`.
It documents no `method` or `auth_state`, so ingestion defaults those to
`Method::Any` and `AuthKind::Unknown` and never fabricates an
unauthenticated verdict. The crate accepts optional extension fields
`method`, `auth_state`, and `evidence`; the full shape is documented in
`src/lib.rs`.

## Wasm lane evidence

Build-only (2026-12-14):

```
cargo build -p sec-inventory --target wasm32-unknown-unknown
cargo build -p sec-inventory --target wasm32-wasip1
```

Both targets build. No wasm test runner is wired for this crate.
