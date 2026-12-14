//! The decision procedure: one advisory against one surface and lock view.

use crate::advisory::Advisory;
use crate::lock::LockView;
use crate::record::{EvidenceStep, ReachabilityRecord, UnreachableReason, Verdict};
use crate::surface::Surface;
use alloc::format;
use alloc::vec::Vec;
use sec_graph::TrustGraph;
use sec_inventory::Inventory;

/// Decide one advisory against the surface and the lock view.
///
/// The decision runs in a fixed order, each step a decisive fact:
///
/// 1. version: the package must be locked and the locked version affected,
///    else `VersionNotInLock`;
/// 2. features: every feature the advisory declares as gating the
///    vulnerable path must not be declared disabled, else
///    `FeatureDisabled`;
/// 3. graph: the package must have a surface node, and the node must not be
///    dead (`DeadCode`), and an entry point must reach it (`PathAbsent`
///    otherwise). A reachable node records the shortest weighted path as
///    its witness.
///
/// Deterministic: no clock, no environment, no randomness. A graph that
/// does not match the inventory's surface layout only produces a defined
/// unreachable verdict, never a panic.
#[must_use]
pub fn evaluate(
    advisory: &Advisory,
    graph: &TrustGraph,
    inventory: &Inventory,
    lock_info: &LockView,
) -> ReachabilityRecord {
    let nodes = graph.node_count();
    let Some(locked) = lock_info.version(advisory.package()) else {
        return unreachable(
            advisory,
            UnreachableReason::VersionNotInLock,
            "the package is not in the lock view",
            nodes,
        );
    };
    if !advisory.affects(locked) {
        return unreachable(
            advisory,
            UnreachableReason::VersionNotInLock,
            &format!("locked {locked} is outside the affected ranges"),
            nodes,
        );
    }
    let disabled = advisory
        .gated_on_features()
        .iter()
        .find(|feature| lock_info.is_disabled(advisory.package(), feature.as_str()));
    if let Some(feature) = disabled {
        return unreachable(
            advisory,
            UnreachableReason::FeatureDisabled,
            &format!("feature {feature} is declared disabled"),
            nodes,
        );
    }
    let surface = Surface::from_parts(graph, inventory);
    let entry_nodes: Vec<usize> = surface.entries().iter().map(|&(_, node)| node).collect();
    let Some(target) = surface.node(advisory.package()) else {
        return unreachable(
            advisory,
            UnreachableReason::PathAbsent,
            "the package has no node on the surface",
            nodes,
        );
    };
    if let Some(path) = graph.min_attack_path(&entry_nodes, &[target]) {
        return ReachabilityRecord::new(
            advisory.clone(),
            Verdict::Reachable,
            evidence_steps(graph, path.vertices()),
            &format!(
                "shortest path costs {} over {} hops from an entry point",
                path.cost(),
                path.hops()
            ),
            nodes,
        );
    }
    let radius = graph.blast_radius(target);
    if radius.count() <= 1 && !entry_nodes.contains(&target) {
        return unreachable(
            advisory,
            UnreachableReason::DeadCode,
            "no node reaches the package node",
            nodes,
        );
    }
    unreachable(
        advisory,
        UnreachableReason::PathAbsent,
        "no entry point reaches the package node",
        nodes,
    )
}

/// An unreachable record with empty evidence.
fn unreachable(
    advisory: &Advisory,
    why: UnreachableReason,
    notes: &str,
    graph_nodes: usize,
) -> ReachabilityRecord {
    ReachabilityRecord::new(
        advisory.clone(),
        Verdict::unreachable(why),
        Vec::new(),
        notes,
        graph_nodes,
    )
}

/// The witness steps of a reconstructed path. Each hop records the first
/// out-edge to the next vertex (parallel edges share endpoints).
fn evidence_steps(graph: &TrustGraph, vertices: &[usize]) -> Vec<EvidenceStep> {
    let mut steps = Vec::with_capacity(vertices.len());
    let mut previous: Option<usize> = None;
    for &node in vertices {
        match previous {
            None => steps.push(EvidenceStep::start(node)),
            Some(from) => {
                let kind = graph
                    .out_edges(from)
                    .find(|out| out.to == node)
                    .map(|out| out.kind);
                match kind {
                    Some(edge) => steps.push(EvidenceStep::hop(node, edge)),
                    // unreachable on a reconstructed path: keep the witness total
                    None => steps.push(EvidenceStep::start(node)),
                }
            }
        }
        previous = Some(node);
    }
    steps
}
