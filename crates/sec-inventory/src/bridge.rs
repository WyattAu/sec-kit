//! The bridge from an inventory into the security posture graph.
//!
//! Every entry point becomes an [`sec_graph::NodeKind::EntryPoint`] node
//! and every distinct surface (first route segment) becomes a
//! [`sec_graph::NodeKind::Service`] node; an
//! [`sec_graph::EdgeKind::Exposure`] edge runs entry -> service. A
//! blast-radius read on a service node then returns every entry point
//! that can reach it.

use crate::inventory::Inventory;
use crate::route::normalize_route;
use alloc::string::String;
use alloc::vec::Vec;
use sec_graph::{EdgeKind, NodeKind, Reach, SecError, TrustGraph, TypedEdge};

/// A bridged exposure graph with its node maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureGraph {
    graph: TrustGraph,
    services: Vec<(String, usize)>,
    entries: Vec<(String, usize)>,
}

impl ExposureGraph {
    /// The underlying trust graph.
    #[must_use]
    pub fn graph(&self) -> &TrustGraph {
        &self.graph
    }

    /// The node id of a surface (first route segment), if present.
    #[must_use]
    pub fn service_node(&self, segment: &str) -> Option<usize> {
        self.services
            .iter()
            .find(|(name, _)| name == segment)
            .map(|&(_, node)| node)
    }

    /// The node id of a route, if present. The route is normalized
    /// before lookup.
    #[must_use]
    pub fn entry_node(&self, route: &str) -> Option<usize> {
        let route = normalize_route(route);
        self.entries
            .iter()
            .find(|(name, _)| name == &route)
            .map(|&(_, node)| node)
    }

    /// Reverse reachability from a node, as in
    /// [`TrustGraph::blast_radius`].
    #[must_use]
    pub fn blast_radius(&self, node: usize) -> Reach {
        self.graph.blast_radius(node)
    }

    /// The surface node ids, ascending.
    #[must_use]
    pub fn service_nodes(&self) -> Vec<usize> {
        self.services.iter().map(|&(_, node)| node).collect()
    }

    /// The entry node ids, in inventory order.
    #[must_use]
    pub fn entry_nodes(&self) -> Vec<usize> {
        self.entries.iter().map(|&(_, node)| node).collect()
    }
}

/// Bridge an inventory into a trust graph: entry points reach their
/// surface through [`EdgeKind::Exposure`] edges.
///
/// # Errors
/// [`SecError::Empty`] when the inventory has no entry points: there is
/// no surface to graph, and the empty case is marked rather than padded
/// with a phantom node.
pub fn exposure_graph(inventory: &Inventory) -> Result<ExposureGraph, SecError> {
    if inventory.is_empty() {
        return Err(SecError::Empty);
    }
    let mut services: Vec<(String, usize)> = Vec::new();
    for entry in inventory.entries() {
        let segment = surface_segment(entry.route());
        if !services.iter().any(|(name, _)| name == segment) {
            services.push((String::from(segment), 0));
        }
    }
    services.sort();
    for (index, (_, node)) in services.iter_mut().enumerate() {
        *node = index;
    }
    let service_count = services.len();
    let mut nodes: Vec<NodeKind> = Vec::with_capacity(service_count + inventory.len());
    for _ in 0..service_count {
        nodes.push(NodeKind::Service);
    }
    let mut entries: Vec<(String, usize)> = Vec::with_capacity(inventory.len());
    let mut edges: Vec<TypedEdge> = Vec::with_capacity(inventory.len());
    for (offset, entry) in inventory.entries().iter().enumerate() {
        let node = service_count + offset;
        nodes.push(NodeKind::EntryPoint);
        entries.push((String::from(entry.route()), node));
        let segment = surface_segment(entry.route());
        if let Some(&(_, service)) = services.iter().find(|(name, _)| name == segment) {
            edges.push(TypedEdge::new(node, service, EdgeKind::Exposure, 1));
        }
    }
    let graph = TrustGraph::new(&nodes, &edges)?;
    Ok(ExposureGraph {
        graph,
        services,
        entries,
    })
}

/// The surface of a route: its first non-empty segment, or `root`.
fn surface_segment(route: &str) -> &str {
    route
        .split('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or("root")
}
