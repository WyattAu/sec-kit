//! The law harnesses (ADR-0028 harness): reachability decision records as
//! executable laws. `property-test` tier.
//!
//! L-1 zero denominator resilience, L-2 record merge lattice, L-4 records
//! carry node counts, L-5 causal isolation.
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

use crate::advisory::{Advisory, Version, VersionRange};
use crate::evaluate::evaluate;
use crate::lock::LockView;
use crate::record::{EvidenceStep, ReachabilityRecord, UnreachableReason, Verdict};
use crate::surface::Surface;
use alloc::vec;
use alloc::vec::Vec;
use proptest::prelude::*;
use sec_graph::{EdgeKind, NodeKind, TrustGraph, TypedEdge};
use sec_inventory::{AuthKind, EntryPoint, Inventory, Method, SourceKind};

const ROUTES: [&str; 4] = [
    "/admin/users",
    "/api/items/:id",
    "/api/items/42/",
    "/health",
];

fn method_at(index: u8) -> Method {
    match index % 6 {
        0 => Method::Get,
        1 => Method::Post,
        2 => Method::Delete,
        3 => Method::Any,
        4 => Method::Put,
        _ => Method::Head,
    }
}

fn auth_at(index: u8) -> AuthKind {
    match index % 4 {
        0 => AuthKind::Required,
        1 => AuthKind::None,
        2 => AuthKind::Optional,
        _ => AuthKind::Unknown,
    }
}

fn source_at(index: u8) -> SourceKind {
    match index % 3 {
        0 => SourceKind::Static,
        1 => SourceKind::Penthera,
        _ => SourceKind::Manual,
    }
}

fn segment(route: &str) -> &str {
    route
        .split('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or("root")
}

struct World {
    graph: TrustGraph,
    inventory: Inventory,
    lock: LockView,
}

/// A world whose graph keeps the inventory's surface layout as its node
/// prefix (services sorted, then entries) and adds arbitrary extra edges.
fn generated_world(raw: &[(u8, u8, u8, u8)], extra: &[(u8, u8, u8)]) -> World {
    let mut inventory = Inventory::new();
    for &(route, method, auth, source) in raw {
        inventory.add(EntryPoint::new(
            "entry",
            ROUTES[usize::from(route) % ROUTES.len()],
            &[method_at(method)],
            auth_at(auth),
            source_at(source),
        ));
    }
    let mut segments: Vec<&str> = Vec::new();
    for entry in inventory.entries() {
        let segment = segment(entry.route());
        if !segments.contains(&segment) {
            segments.push(segment);
        }
    }
    segments.sort_unstable();
    let mut nodes: Vec<NodeKind> = vec![NodeKind::Service; segments.len()];
    nodes.extend(inventory.entries().iter().map(|_| NodeKind::EntryPoint));
    if nodes.is_empty() {
        nodes.push(NodeKind::Service);
    }
    let n = nodes.len();
    let mut edges: Vec<TypedEdge> = Vec::new();
    for (offset, entry) in inventory.entries().iter().enumerate() {
        if let Some(service) = segments.iter().position(|s| *s == segment(entry.route())) {
            edges.push(TypedEdge::new(
                segments.len() + offset,
                service,
                EdgeKind::Exposure,
                1,
            ));
        }
    }
    for &(from, to, weight) in extra {
        edges.push(TypedEdge::new(
            usize::from(from) % n,
            usize::from(to) % n,
            EdgeKind::Dependency,
            u32::from(weight % 3) + 1,
        ));
    }
    let graph = TrustGraph::new(&nodes, &edges).expect("a generated world graphs");
    let mut lock = LockView::new();
    lock.insert("admin", Version::new(1, 0, 0));
    for segment in &segments {
        lock.insert(segment, Version::new(1, 0, 0));
    }
    World {
        graph,
        inventory,
        lock,
    }
}

fn raw_inventory() -> impl Strategy<Value = Vec<(u8, u8, u8, u8)>> {
    proptest::collection::vec((0u8..4u8, 0u8..6u8, 0u8..4u8, 0u8..3u8), 0..10)
}

fn raw_edges() -> impl Strategy<Value = Vec<(u8, u8, u8)>> {
    proptest::collection::vec((0u8..8u8, 0u8..8u8, 1u8..4u8), 0..8)
}

/// The advisory under test: affects every version, gated on `simd`.
fn admin_advisory() -> Advisory {
    Advisory::new(
        "RUSTSEC-2024-0344",
        "admin",
        &[VersionRange::at_least(Version::new(0, 0, 0))],
        "vulnerable backend",
    )
    .gated_on(&["simd"])
}

fn verdict_at(rank: u8) -> Verdict {
    match rank {
        0 => Verdict::unreachable(UnreachableReason::VersionNotInLock),
        1 => Verdict::unreachable(UnreachableReason::FeatureDisabled),
        2 => Verdict::unreachable(UnreachableReason::DeadCode),
        3 => Verdict::unreachable(UnreachableReason::PathAbsent),
        _ => Verdict::Reachable,
    }
}

fn record_at(rank: u8, evidence_len: usize, notes: &str) -> ReachabilityRecord {
    let advisory = Advisory::new("RUSTSEC-0000-0001", "pkg", &[], "law");
    let evidence: Vec<EvidenceStep> = (0..evidence_len).map(EvidenceStep::start).collect();
    ReachabilityRecord::new(advisory, verdict_at(rank), evidence, notes, 6)
}

/// The verdict lattice, weakest to strongest: the declaration order of
/// the unreachable reasons, then `Reachable`.
fn verdict_ladder() -> [Verdict; 5] {
    [
        verdict_at(0),
        verdict_at(1),
        verdict_at(2),
        verdict_at(3),
        verdict_at(4),
    ]
}

/// L-1: empty inputs are defined, not a panic: an empty inventory, an
/// empty lock view, and an advisory with empty id and package all decide.
pub fn empty_inputs_are_defined() {
    proptest!(|(extra in raw_edges())| {
        let world = generated_world(&[], &extra);
        prop_assert!(world.inventory.is_empty());
        let advisory = Advisory::new("", "", &[VersionRange::at_least(Version::new(0, 0, 0))], "");
        let record = evaluate(&advisory, &world.graph, &world.inventory, &LockView::new());
        prop_assert!(!record.is_reachable());
        prop_assert_eq!(record.verdict().reason(), Some(UnreachableReason::VersionNotInLock));
        prop_assert_eq!(record.graph_nodes(), world.graph.node_count());
        prop_assert!(record.evidence().is_empty());
        let mut lock = LockView::new();
        lock.insert("", Version::new(0, 0, 0));
        let record = evaluate(&advisory, &world.graph, &world.inventory, &lock);
        prop_assert!(!record.is_reachable());
        prop_assert_eq!(record.verdict().reason(), Some(UnreachableReason::PathAbsent));
    });
}

/// L-2: record merge is the lattice join: commutative, associative,
/// idempotent, and the stronger verdict always wins.
pub fn record_merge_is_a_lattice() {
    proptest!(|(
        ra in 0u8..5,
        rb in 0u8..5,
        rc in 0u8..5,
        la in 0usize..3,
        lb in 0usize..3,
        lc in 0usize..3,
        na in 0usize..3,
        nb in 0usize..3,
        nc in 0usize..3,
    )| {
        let notes = ["", "a", "z"];
        let a = record_at(ra, la, notes[na]);
        let b = record_at(rb, lb, notes[nb]);
        let c = record_at(rc, lc, notes[nc]);
        prop_assert_eq!(a.merge(&b), b.merge(&a));
        prop_assert_eq!(a.merge(&a), a.clone());
        prop_assert_eq!(a.merge(&b).merge(&c), a.merge(&b.merge(&c)));
        prop_assert_eq!(
            a.merge(&b).verdict().rank(),
            a.verdict().rank().max(b.verdict().rank())
        );
        prop_assert_eq!(a.merge(&b).graph_nodes(), a.graph_nodes());
    });
}

/// L-4: every record carries the node count it was decided over, every
/// witness node is inside it, and a reachable record has a witness that
/// starts at an entry point.
pub fn records_carry_node_counts() {
    proptest!(|(raw in raw_inventory(), extra in raw_edges())| {
        let world = generated_world(&raw, &extra);
        let advisory = admin_advisory();
        let record = evaluate(&advisory, &world.graph, &world.inventory, &world.lock);
        prop_assert_eq!(record.graph_nodes(), world.graph.node_count());
        for step in record.evidence() {
            prop_assert!(step.node() < record.graph_nodes());
        }
        if record.is_reachable() {
            prop_assert!(!record.evidence().is_empty());
            let surface = Surface::from_parts(&world.graph, &world.inventory);
            let first = record.evidence().first().unwrap().node();
            prop_assert!(surface.entries().iter().any(|&(_, node)| node == first));
        }
        let surface = Surface::from_parts(&world.graph, &world.inventory);
        prop_assert_eq!(surface.graph_nodes(), world.graph.node_count());
    });
}

/// L-5: causal isolation. Toggling a declared feature of an unrelated
/// package leaves a record byte-identical; toggling the advisory's own
/// gated feature is the only feature change that flips the verdict.
pub fn unrelated_feature_toggle_is_isolated() {
    proptest!(|(raw in raw_inventory(), extra in raw_edges())| {
        let world = generated_world(&raw, &extra);
        let advisory = admin_advisory();
        let base = evaluate(&advisory, &world.graph, &world.inventory, &world.lock);
        prop_assert_ne!(
            base.verdict(),
            Verdict::unreachable(UnreachableReason::FeatureDisabled)
        );
        let mut unrelated = world.lock.clone();
        unrelated.declare_disabled("health", "turbo");
        let after = evaluate(&advisory, &world.graph, &world.inventory, &unrelated);
        prop_assert_eq!(&base, &after);
        let mut own = world.lock.clone();
        own.declare_disabled("admin", "simd");
        let changed = evaluate(&advisory, &world.graph, &world.inventory, &own);
        prop_assert_eq!(
            changed.verdict(),
            Verdict::unreachable(UnreachableReason::FeatureDisabled)
        );
    });
}

/// Lattice law: the ladder is strictly increasing in rank and a join of any
/// pair is the later ladder element.
pub fn verdict_ladder_is_total() {
    let ladder = verdict_ladder();
    for (rank, verdict) in ladder.iter().enumerate() {
        assert_eq!(usize::from(verdict.rank()), rank);
    }
    let advisory = Advisory::new("RUSTSEC-0000-0002", "pkg", &[], "ladder");
    for (left_rank, left) in ladder.iter().enumerate() {
        for (right_rank, right) in ladder.iter().enumerate() {
            let a = ReachabilityRecord::new(advisory.clone(), *left, Vec::new(), "", 1);
            let b = ReachabilityRecord::new(advisory.clone(), *right, Vec::new(), "", 1);
            let joined = a.merge(&b);
            assert_eq!(joined.verdict(), ladder[left_rank.max(right_rank)]);
        }
    }
}
