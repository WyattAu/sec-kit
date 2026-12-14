//! The named reachable surface: routes and services mapped onto graph nodes.

use alloc::string::String;
use alloc::vec::Vec;
use sec_graph::TrustGraph;
use sec_inventory::Inventory;

/// The named surface of a posture graph.
///
/// Node ids follow the layout of the inventory exposure bridge
/// (`sec_inventory::exposure_graph`): distinct first route segments occupy
/// `0..s` in sorted name order, and the inventory's entry points follow in
/// inventory order. The graph only supplies the node count: extra nodes
/// beyond that prefix (a merged dependency graph, for example) are counted
/// but stay unnamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Surface {
    services: Vec<(String, usize)>,
    entries: Vec<(String, usize)>,
    graph_nodes: usize,
}

impl Surface {
    /// Pair an inventory's routes with a graph's node ids.
    #[must_use]
    pub fn from_parts(graph: &TrustGraph, inventory: &Inventory) -> Self {
        let mut segments: Vec<&str> = Vec::new();
        for entry in inventory.entries() {
            let segment = surface_segment(entry.route());
            if !segments.contains(&segment) {
                segments.push(segment);
            }
        }
        segments.sort_unstable();
        let services: Vec<(String, usize)> = segments
            .iter()
            .enumerate()
            .map(|(node, segment)| (String::from(*segment), node))
            .collect();
        let entries: Vec<(String, usize)> = inventory
            .entries()
            .iter()
            .enumerate()
            .map(|(offset, entry)| (String::from(entry.route()), services.len() + offset))
            .collect();
        Self {
            services,
            entries,
            graph_nodes: graph.node_count(),
        }
    }

    /// The service nodes: first route segment to node id, sorted by name.
    #[must_use]
    pub fn services(&self) -> &[(String, usize)] {
        &self.services
    }

    /// The entry nodes: normalized route to node id, inventory order.
    #[must_use]
    pub fn entries(&self) -> &[(String, usize)] {
        &self.entries
    }

    /// The node id named `name`, services first, then entry routes.
    #[must_use]
    pub fn node(&self, name: &str) -> Option<usize> {
        self.services
            .iter()
            .chain(self.entries.iter())
            .find(|(candidate, _)| candidate.as_str() == name)
            .map(|&(_, node)| node)
    }

    /// The node count of the graph this surface was paired with (L-4).
    #[must_use]
    pub fn graph_nodes(&self) -> usize {
        self.graph_nodes
    }

    /// True when the inventory declared no entry points.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The first non-empty route segment: the same surface rule as the
/// exposure bridge.
fn surface_segment(route: &str) -> &str {
    route
        .split('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or("root")
}
