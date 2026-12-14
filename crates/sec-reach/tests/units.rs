//! Known-answer tests: the version algebra, surface naming, the decision
//! procedure, and the verdict lattice.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test code: panics are the signal

use sec_graph::{EdgeKind, NodeKind, TrustGraph, TypedEdge};
use sec_inventory::{AuthKind, EntryPoint, Inventory, Method, SourceKind, exposure_graph};
use sec_reach::{
    Advisory, EvidenceStep, LockView, ReachabilityRecord, Surface, UnreachableReason, Verdict,
    Version, VersionRange, evaluate,
};

fn version(text: &str) -> Version {
    Version::parse(text).expect("valid version")
}

fn entry(route: &str) -> EntryPoint {
    EntryPoint::new(
        "entry",
        route,
        &[Method::Get],
        AuthKind::None,
        SourceKind::Static,
    )
}

fn inventory(routes: &[&str]) -> Inventory {
    let mut inventory = Inventory::new();
    for route in routes {
        inventory.add(entry(route));
    }
    inventory
}

/// A 3.x advisory against a service named `admin` (the dalek-D2 shape).
fn admin_advisory() -> Advisory {
    Advisory::new(
        "RUSTSEC-2024-0344",
        "admin",
        &[VersionRange::below(version("4.0.0"))],
        "vulnerable backend",
    )
}

/// The surface layout for `/admin` + `/helper` with one entry: two service
/// nodes, then the entry node.
fn two_service_graph(edges: &[(usize, usize)]) -> TrustGraph {
    let nodes = [NodeKind::Service, NodeKind::Service, NodeKind::EntryPoint];
    let edges: Vec<TypedEdge> = edges
        .iter()
        .map(|&(from, to)| TypedEdge::new(from, to, EdgeKind::Dependency, 1))
        .collect();
    TrustGraph::new(&nodes, &edges).expect("the fixture graph is valid")
}

fn locked(package: &str, text: &str) -> LockView {
    let mut lock = LockView::new();
    lock.insert(package, version(text));
    lock
}

#[test]
fn version_ordering_and_ranges() {
    assert!(version("1.2.3") < version("1.10.0"));
    assert_eq!(version("1.2.3-alpha.1"), version("1.2.3"));
    assert_eq!(version("1.2.3+build.7"), version("1.2.3"));
    assert_eq!(Version::parse("1.2"), None);
    assert_eq!(Version::parse("1.2.3.4"), None);
    assert_eq!(Version::parse("x.y.z"), None);
    let range = VersionRange::bounded(version("1.0.0"), version("2.0.0"));
    assert!(range.contains(&version("1.0.0")));
    assert!(range.contains(&version("1.9.9")));
    assert!(!range.contains(&version("2.0.0")));
    assert!(VersionRange::at_least(version("1.0.0")).contains(&version("9.9.9")));
    assert!(VersionRange::below(version("1.0.0")).contains(&version("0.0.1")));
}

#[test]
fn surface_names_segments_and_routes() {
    let inventory = inventory(&["/admin/users", "/health"]);
    let exposure = exposure_graph(&inventory).expect("inventory graphs");
    let surface = Surface::from_parts(exposure.graph(), &inventory);
    let services: Vec<(&str, usize)> = surface
        .services()
        .iter()
        .map(|(name, node)| (name.as_str(), *node))
        .collect();
    assert_eq!(services, [("admin", 0), ("health", 1)]);
    assert_eq!(
        surface.node("/health"),
        exposure.entry_node("/health"),
        "entry routes are named too"
    );
    assert_eq!(surface.node("missing"), None);
    assert_eq!(surface.graph_nodes(), exposure.graph().node_count());
}

#[test]
fn reachable_records_the_shortest_path() {
    let inventory = inventory(&["/admin/users"]);
    let exposure = exposure_graph(&inventory).expect("inventory graphs");
    let record = evaluate(
        &admin_advisory(),
        exposure.graph(),
        &inventory,
        &locked("admin", "3.9.0"),
    );
    assert_eq!(record.verdict(), Verdict::Reachable);
    assert!(record.is_reachable());
    assert_eq!(record.graph_nodes(), exposure.graph().node_count());
    let entry_node = exposure.entry_node("/admin/users").unwrap();
    let service_node = exposure.service_node("admin").unwrap();
    assert_eq!(
        record.evidence(),
        &[
            EvidenceStep::start(entry_node),
            EvidenceStep::hop(service_node, EdgeKind::Exposure),
        ]
    );
    assert!(record.notes().contains("costs 1"));
}

#[test]
fn unreachable_by_version() {
    let inventory = inventory(&["/admin/users"]);
    let exposure = exposure_graph(&inventory).expect("inventory graphs");
    let record = evaluate(
        &admin_advisory(),
        exposure.graph(),
        &inventory,
        &locked("admin", "4.1.3"),
    );
    assert_eq!(
        record.verdict(),
        Verdict::unreachable(UnreachableReason::VersionNotInLock)
    );
    assert_eq!(record.evidence().len(), 0);
    assert!(record.notes().contains("4.1.3"));
    let absent = evaluate(
        &admin_advisory(),
        exposure.graph(),
        &inventory,
        &LockView::new(),
    );
    assert_eq!(
        absent.verdict().reason(),
        Some(UnreachableReason::VersionNotInLock)
    );
}

#[test]
fn unreachable_by_path_absence() {
    let inventory = inventory(&["/admin", "/helper"]);
    let graph = two_service_graph(&[(1, 0)]);
    let record = evaluate(
        &admin_advisory(),
        &graph,
        &inventory,
        &locked("admin", "3.0.0"),
    );
    assert_eq!(
        record.verdict(),
        Verdict::unreachable(UnreachableReason::PathAbsent)
    );
    assert_eq!(record.evidence().len(), 0);
}

#[test]
fn unreached_isolated_node_is_dead_code() {
    let inventory = inventory(&["/admin", "/helper"]);
    let graph = two_service_graph(&[(2, 1)]);
    let record = evaluate(
        &admin_advisory(),
        &graph,
        &inventory,
        &locked("admin", "3.0.0"),
    );
    assert_eq!(
        record.verdict(),
        Verdict::unreachable(UnreachableReason::DeadCode)
    );
}

#[test]
fn feature_disabled_requires_a_declaration() {
    let inventory = inventory(&["/admin"]);
    let exposure = exposure_graph(&inventory).expect("inventory graphs");
    let advisory = admin_advisory().gated_on(&["simd_backend"]);
    let mut lock = locked("admin", "3.0.0");
    let not_declared = evaluate(&advisory, exposure.graph(), &inventory, &lock);
    assert_eq!(
        not_declared.verdict(),
        Verdict::Reachable,
        "an undeclared feature state is never guessed"
    );
    lock.declare_disabled("admin", "simd_backend");
    let declared = evaluate(&advisory, exposure.graph(), &inventory, &lock);
    assert_eq!(
        declared.verdict(),
        Verdict::unreachable(UnreachableReason::FeatureDisabled)
    );
    let mut unrelated = locked("admin", "3.0.0");
    unrelated.declare_disabled("admin", "unrelated");
    let ignored = evaluate(&advisory, exposure.graph(), &inventory, &unrelated);
    assert_eq!(
        ignored.verdict(),
        Verdict::Reachable,
        "a disabled feature the advisory does not gate on is ignored"
    );
}

#[test]
fn verdict_merge_is_the_lattice_join() {
    let advisory = admin_advisory();
    let reasons = [
        UnreachableReason::VersionNotInLock,
        UnreachableReason::FeatureDisabled,
        UnreachableReason::DeadCode,
        UnreachableReason::PathAbsent,
    ];
    let mut verdicts: Vec<Verdict> = reasons
        .iter()
        .map(|&why| Verdict::unreachable(why))
        .collect();
    verdicts.push(Verdict::Reachable);
    for (rank, verdict) in verdicts.iter().enumerate() {
        assert_eq!(usize::from(verdict.rank()), rank);
    }
    for left in &verdicts {
        for right in &verdicts {
            let a = ReachabilityRecord::new(advisory.clone(), *left, Vec::new(), "a", 4);
            let b = ReachabilityRecord::new(advisory.clone(), *right, Vec::new(), "b", 4);
            let forward = a.merge(&b);
            let backward = b.merge(&a);
            assert_eq!(forward, backward, "merge is commutative");
            assert_eq!(forward.verdict().rank(), left.rank().max(right.rank()));
            let triple = forward.merge(&a);
            assert_eq!(triple.merge(&b), a.merge(&forward), "merge is associative");
        }
    }
    let reachable =
        ReachabilityRecord::new(advisory.clone(), Verdict::Reachable, Vec::new(), "r", 4);
    let exculpated = ReachabilityRecord::new(
        advisory,
        Verdict::unreachable(UnreachableReason::VersionNotInLock),
        Vec::new(),
        "v",
        4,
    );
    assert_eq!(reachable.merge(&exculpated).verdict(), Verdict::Reachable);
    assert_eq!(exculpated.merge(&reachable).verdict(), Verdict::Reachable);
}

#[test]
fn empty_inputs_are_defined() {
    let graph = TrustGraph::new(&[NodeKind::Service], &[]).expect("one node is valid");
    let record = evaluate(
        &admin_advisory(),
        &graph,
        &Inventory::new(),
        &LockView::new(),
    );
    assert_eq!(
        record.verdict().reason(),
        Some(UnreachableReason::VersionNotInLock)
    );
    assert_eq!(record.graph_nodes(), 1);
    let record = evaluate(
        &admin_advisory(),
        &graph,
        &Inventory::new(),
        &locked("admin", "3.0.0"),
    );
    assert_eq!(
        record.verdict().reason(),
        Some(UnreachableReason::PathAbsent)
    );
}
