//! Kani verification harnesses (model checking).
//!
//! The crate's CONSTRUCTION contract is checked exhaustively over the
//! complete bounded graph domain: every 2-node graph with 2 selector-encoded
//! edges (kind and weight included) for the invariants, and full-domain
//! symbolic `u8` endpoints for the refusal contract. Run with
//! `cargo kani -Z unstable-options --ignore-global-asm` from the crate
//! directory; results are recorded in REQUIREMENTS.md.
//!
//! Properties:
//! - P1 construction invariants: metadata alignment (each out-edge's target
//!   equals the CSR neighbor at the same position), per-kind and per-weight
//!   conservation between the input edge list and the stored metadata, and
//!   row lengths summing to the edge count.
//! - P3 construction refusal: out-of-range endpoints refused with the exact
//!   first-offender error naming the edge index and the bad vertex (in the
//!   crate's check order, `from` first), `n == 0` refused with `Empty`, and
//!   weight 0 refused with `ZeroWeight`.
//!
//! NOT CLAIMED at this tier: the algorithm contracts (blast radius, attack
//! paths, k-core). They stay with the property tier (differential against
//! the naive oracle) because BFS and heap traversal over `Vec` are
//! pathological for CBMC symex, the same recorded non-convergence as
//! math-kit's reachability harness.
#![allow(dead_code)]

use crate::{EdgeKind, NodeKind, SecError, TrustGraph, TypedEdge};
use alloc::vec;
use alloc::vec::Vec;

/// Edges per bounded graph.
const EDGES: usize = 2;
/// All possible (from, to) pairs over a 2-node graph.
const PAIRS: [(u8, u8); 4] = [(0, 1), (1, 0), (0, 0), (1, 1)];
/// The edge kinds the selector chooses from.
const KINDS: [EdgeKind; 2] = [EdgeKind::Trust, EdgeKind::Escalation];

/// A bounded graph over the COMPLETE finite domain: n = 2 fixed, E edges
/// each picked by selectors over the pair, kind, and weight domains
/// (concrete per path). Returns the input edges so invariants can compare
/// the graph against them.
fn concrete_domain_graph<const E: usize>() -> (Vec<NodeKind>, Vec<TypedEdge>, TrustGraph) {
    let nodes = vec![NodeKind::Service, NodeKind::Asset];
    let mut edges: Vec<TypedEdge> = Vec::new();
    for _ in 0..E {
        let pair: usize = kani::any();
        kani::assume(pair < PAIRS.len());
        let (from, to) = PAIRS[pair];
        let kind: usize = kani::any();
        kani::assume(kind < KINDS.len());
        let weight: u32 = kani::any();
        kani::assume(weight >= 1 && weight <= 3);
        edges.push(TypedEdge::new(
            usize::from(from),
            usize::from(to),
            KINDS[kind],
            weight,
        ));
    }
    let graph = TrustGraph::new(&nodes, &edges).expect("selector edges are valid by construction");
    (nodes, edges, graph)
}

/// P1: construction invariants hold for every bounded graph.
#[kani::proof]
#[kani::unwind(8)]
fn construction_invariants_hold() {
    let (_, edges, graph) = concrete_domain_graph::<EDGES>();
    assert_eq!(graph.node_count(), 2);
    assert_eq!(graph.edge_count(), EDGES);
    let mut total = 0;
    for v in 0..2usize {
        let row = graph.neighbors(v);
        let mut out = 0;
        for (i, edge) in graph.out_edges(v).enumerate() {
            assert_eq!(edge.to, row[i], "metadata must align with the CSR targets");
            assert!(edge.weight >= 1);
            out += 1;
        }
        assert_eq!(out, row.len());
        total += out;
    }
    assert_eq!(
        total,
        graph.edge_count(),
        "row lengths sum to the edge count"
    );
    for kind in KINDS {
        let input = edges.iter().filter(|e| e.kind == kind).count();
        let stored = (0..2usize)
            .flat_map(|v| graph.out_edges(v))
            .filter(|e| e.kind == kind)
            .count();
        assert_eq!(input, stored, "every input kind is stored exactly once");
    }
    let input_weight: u32 = edges.iter().map(|e| e.weight).sum();
    let stored_weight: u32 = (0..2usize)
        .flat_map(|v| graph.out_edges(v))
        .map(|e| e.weight)
        .sum();
    assert_eq!(
        input_weight, stored_weight,
        "every input weight is stored exactly once"
    );
}

/// P3: construction validates every edge and refuses exactly the first
/// offender, plus the zero-weight and empty-node contracts.
#[kani::proof]
#[kani::unwind(8)]
fn construction_refuses_bad_edges_exactly() {
    assert!(
        matches!(TrustGraph::new(&[], &[]), Err(SecError::Empty)),
        "n == 0 must be refused as Empty"
    );
    let nodes = [NodeKind::Service, NodeKind::Asset];
    const N: usize = 2;
    let mut raw: [(u8, u8); EDGES] = [(0, 0); EDGES];
    for (from, to) in raw.iter_mut() {
        *from = kani::any();
        *to = kani::any();
    }
    let edges: Vec<TypedEdge> = raw
        .iter()
        .map(|&(f, t)| TypedEdge::new(usize::from(f), usize::from(t), EdgeKind::Trust, 1))
        .collect();
    let mut expected = None;
    for (index, edge) in edges.iter().enumerate() {
        if edge.from >= N {
            expected = Some((index, edge.from));
            break;
        }
        if edge.to >= N {
            expected = Some((index, edge.to));
            break;
        }
    }
    match (TrustGraph::new(&nodes, &edges), expected) {
        (Ok(graph), None) => assert_eq!(graph.node_count(), N),
        (Err(SecError::OutOfRange { index, vertex, .. }), Some((i, v))) => {
            assert_eq!(index, i, "the error must name the FIRST bad edge");
            assert_eq!(vertex, v, "the error must name the bad endpoint");
        }
        (got, want) => unreachable!(
            "construction must accept all-in-range lists and name the \
             first offender otherwise (got {got:?}, want {want:?})"
        ),
    }
    let zero = [TypedEdge::new(0, 1, EdgeKind::Trust, 0)];
    assert!(
        matches!(
            TrustGraph::new(&nodes, &zero),
            Err(SecError::ZeroWeight { index: 0 })
        ),
        "weight 0 must be refused with its edge index"
    );
}
