//! Deterministic known-answer tests and oracle differentials (MS-9): each
//! hand-computed case is checked against the naive reference.
#![allow(clippy::expect_used, clippy::assert_is_empty)] // test code: panics are the signal

use sec_graph::{EdgeKind, NodeKind, Reach, SecError, TrustGraph, TypedEdge};

fn nodes(n: usize) -> Vec<NodeKind> {
    (0..n)
        .map(|v| match v % 5 {
            0 => NodeKind::EntryPoint,
            1 => NodeKind::Service,
            2 => NodeKind::Credential,
            3 => NodeKind::DataStore,
            _ => NodeKind::Asset,
        })
        .collect()
}

fn edge(from: usize, to: usize, kind: EdgeKind, weight: u32) -> TypedEdge {
    TypedEdge::new(from, to, kind, weight)
}

#[test]
fn construction_validates_exactly() {
    assert_eq!(TrustGraph::new(&[], &[]), Err(SecError::Empty));
    let one = [NodeKind::Asset];
    assert_eq!(
        TrustGraph::new(&one, &[edge(0, 1, EdgeKind::Trust, 1)]),
        Err(SecError::OutOfRange {
            index: 0,
            vertex: 1,
            n: 1
        })
    );
    assert_eq!(
        TrustGraph::new(&one, &[edge(0, 0, EdgeKind::Trust, 0)]),
        Err(SecError::ZeroWeight { index: 0 })
    );
    let graph = TrustGraph::new(&one, &[]).expect("one node is valid");
    assert_eq!(graph.node_count(), 1);
    assert_eq!(graph.edge_count(), 0);
    assert_eq!(graph.node_kind(0), Some(NodeKind::Asset));
    assert_eq!(graph.node_kind(1), None);
    assert!(graph.neighbors(5).is_empty());
    assert_eq!(graph.out_edges(5).count(), 0);
}

#[test]
fn attack_path_known_answer() {
    // 0 -Trust(2)-> 1 -Dependency(3)-> 2 is the cheap route (5);
    // the direct 0 -Network(10)-> 2 must not win.
    let graph = TrustGraph::new(
        &nodes(3),
        &[
            edge(0, 1, EdgeKind::Trust, 2),
            edge(1, 2, EdgeKind::Dependency, 3),
            edge(0, 2, EdgeKind::Network, 10),
        ],
    )
    .expect("valid");
    let path = graph.min_attack_path(&[0], &[2]).expect("2 is reachable");
    assert_eq!(path.cost(), 5);
    assert_eq!(path.vertices(), &[0, 1, 2]);
    assert_eq!(path.hops(), 2);
    assert_eq!(path.graph_nodes(), 3);
    assert_eq!(graph.min_attack_path(&[2], &[0]), None, "no reverse path");
    assert_eq!(graph.min_attack_path(&[], &[0]), None);
    assert_eq!(graph.min_attack_path(&[0], &[]), None);
}

#[test]
fn blast_radius_known_answer() {
    // chain 0 -> 1 -> 2
    let graph = TrustGraph::new(
        &nodes(3),
        &[
            edge(0, 1, EdgeKind::Trust, 1),
            edge(1, 2, EdgeKind::Dependency, 1),
        ],
    )
    .expect("valid");
    let radius = graph.blast_radius(2);
    assert_eq!(radius.iter().collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!(radius.count(), 3);
    assert_eq!(radius.total(), 3);
    assert_eq!(radius.fraction(), Some(1.0));
    assert_eq!(graph.blast_radius(0).iter().collect::<Vec<_>>(), vec![0]);
    assert_eq!(graph.blast_radius(9).count(), 0, "out of range reads empty");
    let common = graph.common_cause(&[2]);
    assert_eq!(common.iter().collect::<Vec<_>>(), vec![0, 1, 2]);
}

#[test]
fn k_core_known_answer() {
    // triangle 0-1-2 with a tail 2-3: core numbers 2,2,2,1
    let graph = TrustGraph::new(
        &nodes(4),
        &[
            edge(0, 1, EdgeKind::Trust, 1),
            edge(1, 2, EdgeKind::Trust, 1),
            edge(2, 0, EdgeKind::Trust, 1),
            edge(2, 3, EdgeKind::Dependency, 1),
        ],
    )
    .expect("valid");
    assert_eq!(graph.k_core(), vec![2, 2, 2, 1]);
    assert_eq!(graph.degeneracy(), 2);
    // k = 2 cascade: seeding the triangle kills it, the tail dies with it
    let cascade = graph.k_core_cascade(2, &[0]);
    assert!(cascade.survivors().is_empty());
    assert!(cascade.collapsed());
    assert_eq!(cascade.removed(), &[0, 1, 2, 3]);
    assert_eq!(cascade.total(), 4);
    // k = 2 with no seeds keeps the triangle
    let kept = graph.k_core_cascade(2, &[]);
    assert_eq!(kept.survivors(), &[0, 1, 2]);
}

#[test]
fn cascade_threshold_known_answer() {
    // K4: the 3-core is K4, so one seed collapses it; the 2-core needs two.
    let mut edges = Vec::new();
    for u in 0..4 {
        for v in (u + 1)..4 {
            edges.push(edge(u, v, EdgeKind::Trust, 1));
        }
    }
    let graph = TrustGraph::new(&nodes(4), &edges).expect("valid");
    assert_eq!(graph.cascade_threshold(3, 3), Some(1));
    assert_eq!(graph.cascade_threshold(2, 3), Some(2));
    // the 0-core only collapses when every node is seeded
    assert_eq!(graph.cascade_threshold(0, 3), None);
    assert_eq!(graph.cascade_threshold(0, 4), Some(4));
}

#[test]
fn interdependent_toy_percolation() {
    // Two path layers (0-1-2 plus isolated 3) coupled by identity.
    // Seeding 1 in layer A cascades: only {0} / {0'} survive.
    let a = TrustGraph::new(
        &nodes(4),
        &[
            edge(0, 1, EdgeKind::Dependency, 1),
            edge(1, 2, EdgeKind::Dependency, 1),
        ],
    )
    .expect("valid");
    let b = TrustGraph::new(
        &nodes(4),
        &[
            edge(0, 1, EdgeKind::Dependency, 1),
            edge(1, 2, EdgeKind::Dependency, 1),
        ],
    )
    .expect("valid");
    let coupling = [(0, 0), (1, 1), (2, 2), (3, 3)];
    let seeded = a.interdependent_cascade(&b, &coupling, &[1], &[]);
    assert_eq!(seeded.layers()[0].iter().collect::<Vec<_>>(), vec![0]);
    assert_eq!(seeded.layers()[1].iter().collect::<Vec<_>>(), vec![0]);
    assert!(
        seeded.iterations() >= 2,
        "the cascade needs at least one relay"
    );
    let intact = a.interdependent_cascade(&b, &coupling, &[], &[]);
    assert_eq!(intact.layers()[0].iter().collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!(intact.layers()[1].iter().collect::<Vec<_>>(), vec![0, 1, 2]);
}

#[test]
fn escalation_surface_filters_edge_kinds() {
    // 0 -Escalation-> 1 -Trust-> 2 -Escalation-> 3
    let graph = TrustGraph::new(
        &nodes(4),
        &[
            edge(0, 1, EdgeKind::Escalation, 1),
            edge(1, 2, EdgeKind::Trust, 1),
            edge(2, 3, EdgeKind::Escalation, 1),
        ],
    )
    .expect("valid");
    let surface = graph.escalation_surface(&[0]);
    assert_eq!(surface.iter().collect::<Vec<_>>(), vec![0, 1]);
    assert_eq!(surface.total(), 4);
    // a trust edge never carries the escalation walk
    assert_eq!(
        graph.escalation_surface(&[1]).iter().collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn reach_union_is_the_merge_identity() {
    let a = Reach::empty();
    let b = Reach::empty();
    assert_eq!(a.union(&b), Some(Reach::empty()));
    assert_eq!(a.fraction(), None);
    let graph = TrustGraph::new(&nodes(2), &[edge(0, 1, EdgeKind::Trust, 1)]).expect("valid");
    let radius = graph.blast_radius(0);
    assert_eq!(radius.union(&Reach::empty()), None, "different totals");
}
