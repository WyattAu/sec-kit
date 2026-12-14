//! The law harnesses (ADR-0028 harness): the security-graph algebra as
//! executable tests. `property-test` tier.
//!
//! indexing/unwrap are allowed in this module: the fixtures are
//! shape-checked builders and the proptest asserts are the failure signal.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::missing_panics_doc
)]

extern crate alloc;

use crate::oracle::{
    naive_blast_radius, naive_cascade_threshold, naive_interdependent, naive_k_core,
    naive_min_attack_path,
};
use crate::{EdgeKind, NodeKind, Reach, TrustGraph, TypedEdge};
use alloc::vec::Vec;
use math_graph::{CsrGraph, Edge};
use proptest::prelude::*;

const NODE_KINDS: [NodeKind; 5] = [
    NodeKind::EntryPoint,
    NodeKind::Service,
    NodeKind::Credential,
    NodeKind::DataStore,
    NodeKind::Asset,
];

const EDGE_KINDS: [EdgeKind; 5] = [
    EdgeKind::Trust,
    EdgeKind::Dependency,
    EdgeKind::Escalation,
    EdgeKind::Network,
    EdgeKind::Exposure,
];

#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
fn generated_graph(n: usize, raw: &[(usize, usize, u8, u8)]) -> TrustGraph {
    let nodes: Vec<NodeKind> = (0..n).map(|v| NODE_KINDS[v % NODE_KINDS.len()]).collect();
    let edges: Vec<TypedEdge> = raw
        .iter()
        .filter(|&&(f, t, _, _)| f < n && t < n)
        .map(|&(f, t, k, w)| {
            TypedEdge::new(
                f,
                t,
                EDGE_KINDS[usize::from(k) % EDGE_KINDS.len()],
                u32::from(w) % 5 + 1,
            )
        })
        .collect();
    TrustGraph::new(&nodes, &edges).expect("filtered edges are in range and positive")
}

fn raw_edges(graph: &TrustGraph) -> Vec<(usize, usize)> {
    graph.edges().iter().map(|e| (e.from, e.to)).collect()
}

/// L-1: degenerate reads on an edgeless graph are defined, never a panic
/// and never an unmarked division by zero.
pub fn empty_graph_reads_are_defined() {
    proptest!(|(n in 1usize..8usize)| {
        let nodes: Vec<NodeKind> = (0..n).map(|v| NODE_KINDS[v % NODE_KINDS.len()]).collect();
        let graph = TrustGraph::new(&nodes, &[]).expect("no edges cannot be invalid");
        prop_assert_eq!(graph.edge_count(), 0);
        for v in 0..n {
            let radius = graph.blast_radius(v);
            prop_assert!(radius.contains(v));
            prop_assert_eq!(radius.total(), n);
            prop_assert!(radius.fraction().is_some(), "a non-empty graph has a defined fraction");
            prop_assert_eq!(graph.k_core()[v], 0);
            let path = graph.min_attack_path(&[v], &[v]).expect("a node reaches itself");
            prop_assert_eq!(path.cost(), 0);
            prop_assert_eq!(path.vertices(), &[v]);
        }
        prop_assert_eq!(graph.degeneracy(), 0);
        prop_assert_eq!(graph.k_core_cascade(0, &[]).survivors().len(), n);
        prop_assert!(graph.k_core_cascade(1, &[]).collapsed(), "an isolated node has no 1-core");
        prop_assert_eq!(Reach::empty().fraction(), None, "zero volume is marked, not a number");
    });
}

/// X-3 definition: `radius(X)` contains `Y` exactly when `Y` reaches `X`.
pub fn blast_radius_is_reverse_reachability() {
    proptest!(|(n in 1usize..10usize, raw in proptest::collection::vec((0usize..10usize, 0usize..10usize, 0u8..4u8, 0u8..5u8), 0..24))| {
        let graph = generated_graph(n, &raw);
        let pairs = raw_edges(&graph);
        let csr_edges: Vec<Edge> = pairs.iter().map(|&(f, t)| Edge::new(f, t)).collect();
        let csr = CsrGraph::from_edges(n, &csr_edges).expect("filtered edges in range");
        for x in 0..n {
            let radius = graph.blast_radius(x);
            for y in 0..n {
                prop_assert_eq!(
                    radius.contains(y),
                    csr.reachable(y, x),
                    "radius({}) contains {} must equal reachable {} -> {}", x, y, y, x
                );
            }
        }
    });
}

/// X-3 differential: reverse BFS equals the Warshall-closure column.
pub fn blast_radius_matches_warshall_oracle() {
    proptest!(|(n in 1usize..9usize, raw in proptest::collection::vec((0usize..9usize, 0usize..9usize, 0u8..4u8, 0u8..5u8), 0..20))| {
        let graph = generated_graph(n, &raw);
        let pairs = raw_edges(&graph);
        for x in 0..n {
            let radius = graph.blast_radius(x);
            let oracle = naive_blast_radius(n, &pairs, x);
            for (y, &flag) in oracle.iter().enumerate() {
                prop_assert_eq!(radius.contains(y), flag, "x={} y={}", x, y);
            }
        }
    });
}

/// X-2 differential: Dijkstra equals Bellman-Ford relaxation.
pub fn min_attack_path_matches_bellman_ford() {
    proptest!(|(n in 1usize..8usize, raw in proptest::collection::vec((0usize..8usize, 0usize..8usize, 0u8..4u8, 0u8..5u8), 0..18), entries in proptest::collection::vec(0usize..8usize, 0..3), assets in proptest::collection::vec(0usize..8usize, 0..3))| {
        let graph = generated_graph(n, &raw);
        let weighted: Vec<(usize, usize, u32)> = graph
            .edges()
            .iter()
            .map(|e| (e.from, e.to, e.weight))
            .collect();
        let kernel = graph.min_attack_path(&entries, &assets).map(|p| p.cost());
        let oracle = naive_min_attack_path(n, &weighted, &entries, &assets);
        prop_assert_eq!(kernel, oracle);
    });
}

/// L-3: scaling every edge weight by a factor scales the attack-path cost
/// by the same factor and leaves the chosen path unchanged.
pub fn min_attack_path_scales_with_weights() {
    proptest!(|(n in 1usize..7usize, raw in proptest::collection::vec((0usize..7usize, 0usize..7usize, 0u8..4u8, 0u8..5u8), 0..14), factor in 1u8..4u8, entries in proptest::collection::vec(0usize..7usize, 0..3), assets in proptest::collection::vec(0usize..7usize, 0..3))| {
        let graph = generated_graph(n, &raw);
        let nodes: Vec<NodeKind> = (0..n).map(|v| NODE_KINDS[v % NODE_KINDS.len()]).collect();
        let scaled_edges: Vec<TypedEdge> = graph
            .edges()
            .iter()
            .map(|e| TypedEdge::new(e.from, e.to, e.kind, e.weight * u32::from(factor)))
            .collect();
        let scaled = TrustGraph::new(&nodes, &scaled_edges).expect("scaled weights stay positive");
        let base = graph.min_attack_path(&entries, &assets);
        let scaled_path = scaled.min_attack_path(&entries, &assets);
        match (base, scaled_path) {
            (Some(a), Some(b)) => {
                prop_assert_eq!(b.cost(), a.cost() * u64::from(factor));
                prop_assert_eq!(b.vertices(), a.vertices());
            }
            (None, None) => {}
            (a, b) => prop_assert!(false, "definedness changed under scaling: {:?} vs {:?}", a, b),
        }
    });
}

/// X-8 differential: the heap peeling equals exhaustive core peeling.
pub fn k_core_matches_bruteforce() {
    proptest!(|(n in 1usize..8usize, raw in proptest::collection::vec((0usize..8usize, 0usize..8usize, 0u8..4u8, 0u8..5u8), 0..18))| {
        let graph = generated_graph(n, &raw);
        let pairs = raw_edges(&graph);
        prop_assert_eq!(graph.k_core(), naive_k_core(n, &pairs));
        prop_assert_eq!(graph.degeneracy(), naive_k_core(n, &pairs).into_iter().max().unwrap_or(0));
    });
}

/// X-8 differential: the queue cascade equals exhaustive peeling.
pub fn k_core_cascade_matches_naive() {
    proptest!(|(n in 1usize..8usize, raw in proptest::collection::vec((0usize..8usize, 0usize..8usize, 0u8..4u8, 0u8..5u8), 0..18), k in 0usize..4usize, seeds in proptest::collection::vec(0usize..8usize, 0..3))| {
        let graph = generated_graph(n, &raw);
        let pairs = raw_edges(&graph);
        let cascade = graph.k_core_cascade(k, &seeds);
        let oracle = crate::oracle::naive_cascade_survivors(n, &pairs, k, &seeds);
        for (v, &flag) in oracle.iter().enumerate() {
            prop_assert_eq!(
                cascade.survivors().contains(&v),
                flag,
                "k={} v={} seeds={:?}", k, v, seeds
            );
        }
        prop_assert_eq!(cascade.total(), n);
        prop_assert_eq!(cascade.survivors().len() + cascade.removed().len(), n);
    });
}

/// X-8 differential: the bounded seed search equals exhaustive subset
/// enumeration on small graphs.
pub fn cascade_threshold_matches_enumeration() {
    proptest!(|(n in 1usize..6usize, raw in proptest::collection::vec((0usize..6usize, 0usize..6usize, 0u8..4u8, 0u8..5u8), 0..10), k in 0usize..3usize, max_seeds in 0usize..4usize)| {
        let graph = generated_graph(n, &raw);
        let pairs = raw_edges(&graph);
        prop_assert_eq!(
            graph.cascade_threshold(k, max_seeds),
            naive_cascade_threshold(n, &pairs, k, max_seeds),
            "k={} max_seeds={}", k, max_seeds
        );
    });
}

/// L-2: the disjoint union is the identity for reads: radii, core numbers,
/// and attack paths are those of the parts.
pub fn merged_disjoint_is_union() {
    proptest!(|(
        n_a in 1usize..6usize,
        raw_a in proptest::collection::vec((0usize..6usize, 0usize..6usize, 0u8..4u8, 0u8..5u8), 0..10),
        n_b in 1usize..6usize,
        raw_b in proptest::collection::vec((0usize..6usize, 0usize..6usize, 0u8..4u8, 0u8..5u8), 0..10)
    )| {
        let a = generated_graph(n_a, &raw_a);
        let b = generated_graph(n_b, &raw_b);
        let merged = a.merged_disjoint(&b).expect("two valid graphs merge");
        let shift = n_a;
        let core_a = a.k_core();
        let core_b = b.k_core();
        let core_merged = merged.k_core();
        for v in 0..n_a {
            let radius = a.blast_radius(v);
            let radius_merged = merged.blast_radius(v);
            for y in 0..n_a {
                prop_assert_eq!(radius_merged.contains(y), radius.contains(y));
            }
            prop_assert_eq!(core_merged[v], core_a[v]);
        }
        for v in 0..n_b {
            let radius = b.blast_radius(v);
            let radius_merged = merged.blast_radius(shift + v);
            for y in 0..n_b {
                prop_assert_eq!(radius_merged.contains(shift + y), radius.contains(y));
            }
            prop_assert_eq!(core_merged[shift + v], core_b[v]);
        }
        let entries = [0usize];
        let assets: Vec<usize> = (0..n_a).collect();
        prop_assert_eq!(
            merged.min_attack_path(&entries, &assets).map(|p| p.cost()),
            a.min_attack_path(&entries, &assets).map(|p| p.cost())
        );
        let union = a.blast_radius(0).union(&b.blast_radius(0));
        if n_a == n_b {
            let merged = union.expect("equal node counts merge");
            for y in 0..n_a {
                prop_assert_eq!(
                    merged.contains(y),
                    a.blast_radius(0).contains(y) || b.blast_radius(0).contains(y)
                );
            }
        } else {
            prop_assert_eq!(union, None, "reads over different node counts do not merge");
        }
    });
}

/// L-2: edge order is irrelevant: reversing the edge list leaves every read
/// unchanged.
pub fn edge_order_is_invariant() {
    proptest!(|(n in 1usize..8usize, raw in proptest::collection::vec((0usize..8usize, 0usize..8usize, 0u8..4u8, 0u8..5u8), 0..16))| {
        let forward = generated_graph(n, &raw);
        let mut reversed_raw = raw.clone();
        reversed_raw.reverse();
        let backward = generated_graph(n, &reversed_raw);
        prop_assert_eq!(forward.k_core(), backward.k_core());
        for v in 0..n {
            let a = forward.blast_radius(v);
            let b = backward.blast_radius(v);
            for y in 0..n {
                prop_assert_eq!(a.contains(y), b.contains(y));
            }
        }
        let entries = [0usize];
        let assets: Vec<usize> = (0..n).collect();
        prop_assert_eq!(
            forward.min_attack_path(&entries, &assets).map(|p| p.cost()),
            backward.min_attack_path(&entries, &assets).map(|p| p.cost())
        );
    });
}

/// X-4 differential: the escalation surface equals DFS reachability over
/// the escalation-only edge list.
pub fn escalation_surface_matches_filtered_reach() {
    proptest!(|(n in 1usize..8usize, raw in proptest::collection::vec((0usize..8usize, 0usize..8usize, 0u8..4u8, 0u8..5u8), 0..16), entries in proptest::collection::vec(0usize..8usize, 0..2))| {
        let graph = generated_graph(n, &raw);
        let escalation: Vec<(usize, usize)> = graph
            .edges()
            .iter()
            .filter(|e| e.kind == EdgeKind::Escalation)
            .map(|e| (e.from, e.to))
            .collect();
        let surface = graph.escalation_surface(&entries);
        let oracle = crate::oracle::naive_reach(n, &escalation, &entries);
        for (v, &flag) in oracle.iter().enumerate() {
            prop_assert_eq!(surface.contains(v), flag, "v={}", v);
        }
    });
}

/// X-7 differential: the interdependent fixed point equals the
/// closure-based oracle.
pub fn interdependent_cascade_matches_oracle() {
    proptest!(|(
        n_a in 1usize..5usize,
        raw_a in proptest::collection::vec((0usize..5usize, 0usize..5usize, 0u8..4u8, 0u8..5u8), 0..8),
        n_b in 1usize..5usize,
        raw_b in proptest::collection::vec((0usize..5usize, 0usize..5usize, 0u8..4u8, 0u8..5u8), 0..8),
        coupling in proptest::collection::vec((0usize..5usize, 0usize..5usize), 0..5),
        seeds_a in proptest::collection::vec(0usize..5usize, 0..2),
        seeds_b in proptest::collection::vec(0usize..5usize, 0..2)
    )| {
        let a = generated_graph(n_a, &raw_a);
        let b = generated_graph(n_b, &raw_b);
        let cascade = a.interdependent_cascade(&b, &coupling, &seeds_a, &seeds_b);
        let (oracle_a, oracle_b) = naive_interdependent(
            n_a, &raw_edges(&a), n_b, &raw_edges(&b), &coupling, &seeds_a, &seeds_b,
        );
        for (v, &flag) in oracle_a.iter().enumerate() {
            prop_assert_eq!(cascade.layers()[0].contains(v), flag, "layer A v={}", v);
        }
        for (v, &flag) in oracle_b.iter().enumerate() {
            prop_assert_eq!(cascade.layers()[1].contains(v), flag, "layer B v={}", v);
        }
        prop_assert!(cascade.iterations() >= 1);
    });
}
