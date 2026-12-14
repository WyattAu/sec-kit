//! Security posture graphs: typed trust/dependency graphs over a CSR
//! (Compressed Sparse Row) core, with the deterministic security reads of
//! the posture plane (ADR-0027; catalog X-2, X-3, X-4, X-5, X-7, X-8).
//!
//! The topology is [`math_graph::CsrGraph`], the estate's graph substrate.
//! This crate adds typed nodes and edges and the security algorithms:
//! weighted minimum attack paths ([`TrustGraph::min_attack_path`]), blast
//! radius ([`TrustGraph::blast_radius`], reverse reachability), the
//! privilege-escalation surface ([`TrustGraph::escalation_surface`]),
//! k-core decomposition with cascade thresholds
//! ([`TrustGraph::k_core`], [`TrustGraph::k_core_cascade`],
//! [`TrustGraph::cascade_threshold`]), and interdependent percolation
//! across coupled graphs ([`TrustGraph::interdependent_cascade`]).
//!
//! Evidence class: `recorded` (deterministic graph math over caller data).
//! Hot path contract: no panics, no syscalls, `no_std`; allocation only in
//! constructors and returned vectors.
#![no_std]

extern crate alloc;

/// The law harnesses (ADR-0028 harness), behind the `laws` feature.
#[cfg(feature = "laws")]
pub mod laws;
/// The forever-oracle: naive reference formulations, independent of the
/// optimized kernels. Never optimized, never deleted (MS-9).
pub mod oracle;

/// Kani model-checking harnesses: construction invariants over a bounded
/// graph domain. Results in REQUIREMENTS.md.
#[cfg(kani)]
mod verify;

use alloc::collections::BinaryHeap;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;
use math_graph::{CsrGraph, Edge, GraphError};

/// What a node represents in the trust graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    /// An internet-facing or otherwise externally reachable entry point.
    EntryPoint,
    /// A running service.
    Service,
    /// A credential or secret holder.
    Credential,
    /// A data store.
    DataStore,
    /// A protected asset (the thing an attack wants to reach).
    Asset,
}

/// What an edge represents between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EdgeKind {
    /// A trust relationship (one node trusts another's identity).
    Trust,
    /// A runtime or build dependency.
    Dependency,
    /// A privilege escalation (a principal gains another's authority).
    Escalation,
    /// Network reachability.
    Network,
    /// An entry point exposes a service or asset (the surface an attacker
    /// reaches).
    Exposure,
}

/// A typed directed edge: `from` to `to`, with a kind and a positive
/// traversal weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedEdge {
    /// Source node.
    pub from: usize,
    /// Target node.
    pub to: usize,
    /// What the edge represents.
    pub kind: EdgeKind,
    /// Positive traversal cost (attack-path length unit).
    pub weight: u32,
}

impl TypedEdge {
    /// A new typed edge.
    #[must_use]
    pub const fn new(from: usize, to: usize, kind: EdgeKind, weight: u32) -> Self {
        Self {
            from,
            to,
            kind,
            weight,
        }
    }
}

/// An out-edge read from a [`TrustGraph`]: the target plus the edge's kind
/// and weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutEdge {
    /// Target node.
    pub to: usize,
    /// What the edge represents.
    pub kind: EdgeKind,
    /// Positive traversal cost.
    pub weight: u32,
}

/// A construction error for [`TrustGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecError {
    /// The graph needs at least one node.
    Empty,
    /// An edge endpoint exceeded `n - 1`.
    OutOfRange {
        /// The offending edge's position in the input.
        index: usize,
        /// The node id that was out of range.
        vertex: usize,
        /// The node count.
        n: usize,
    },
    /// An edge carried weight 0; attack-path lengths use positive weights.
    ZeroWeight {
        /// The offending edge's position in the input.
        index: usize,
    },
}

impl core::fmt::Display for SecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            SecError::Empty => write!(f, "a trust graph needs at least one node"),
            SecError::OutOfRange { index, vertex, n } => {
                write!(f, "edge {index}: vertex {vertex} out of range (n = {n})")
            }
            SecError::ZeroWeight { index } => {
                write!(f, "edge {index}: weight must be positive")
            }
        }
    }
}

impl core::error::Error for SecError {}

/// A reachable-set read. Carries the node count it was computed over, so no
/// set is consumed without its volume context (L-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    flags: Vec<bool>,
    total: usize,
}

impl Reach {
    /// The empty read over zero nodes (the neutral element for [`Reach::union`]).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            flags: Vec::new(),
            total: 0,
        }
    }

    fn over(flags: Vec<bool>) -> Self {
        let total = flags.len();
        Self { flags, total }
    }

    /// The node count this read was computed over.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// How many nodes are in the set.
    #[must_use]
    pub fn count(&self) -> usize {
        self.flags.iter().filter(|&&flag| flag).count()
    }

    /// True when no node is in the set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }

    /// Whether `v` is in the set. Out-of-range ids are never members.
    #[must_use]
    pub fn contains(&self, v: usize) -> bool {
        self.flags.get(v).copied().unwrap_or(false)
    }

    /// The set as a fraction of the nodes it was computed over, or `None`
    /// when the read covers zero nodes (L-1: the undefined case is marked,
    /// never silently presented as a number).
    #[must_use]
    pub fn fraction(&self) -> Option<f64> {
        if self.total == 0 {
            None
        } else {
            Some(self.count() as f64 / self.total as f64)
        }
    }

    /// The members in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.flags
            .iter()
            .enumerate()
            .filter_map(|(v, &flag)| flag.then_some(v))
    }

    /// The set union, or `None` when the two reads cover different node
    /// counts (they are then not comparable).
    #[must_use]
    pub fn union(&self, other: &Self) -> Option<Self> {
        if self.total != other.total {
            return None;
        }
        let flags = self
            .flags
            .iter()
            .zip(other.flags.iter())
            .map(|(&a, &b)| a || b)
            .collect();
        Some(Self {
            flags,
            total: self.total,
        })
    }
}

/// A weighted attack path from an entry point to an asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackPath {
    cost: u64,
    vertices: Vec<usize>,
    graph_nodes: usize,
}

impl AttackPath {
    /// Total path cost (sum of edge weights).
    #[must_use]
    pub fn cost(&self) -> u64 {
        self.cost
    }

    /// The path's nodes, entry point first, asset last.
    #[must_use]
    pub fn vertices(&self) -> &[usize] {
        &self.vertices
    }

    /// Number of hops (edges) on the path.
    #[must_use]
    pub fn hops(&self) -> usize {
        self.vertices.len().saturating_sub(1)
    }

    /// The node count of the graph the path was computed over (L-4).
    #[must_use]
    pub fn graph_nodes(&self) -> usize {
        self.graph_nodes
    }
}

/// The outcome of a k-core cascade: the surviving core and everything the
/// cascade removed, over the full node count (L-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cascade {
    survivors: Vec<usize>,
    removed: Vec<usize>,
    total: usize,
}

impl Cascade {
    /// The surviving k-core, ascending.
    #[must_use]
    pub fn survivors(&self) -> &[usize] {
        &self.survivors
    }

    /// Every removed node (seeds plus pruning), ascending.
    #[must_use]
    pub fn removed(&self) -> &[usize] {
        &self.removed
    }

    /// The node count the cascade ran over.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// True when the cascade emptied the k-core.
    #[must_use]
    pub fn collapsed(&self) -> bool {
        self.survivors.is_empty()
    }
}

/// The mutual giant components of a two-layer interdependent cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutualCascade {
    layers: [Reach; 2],
    iterations: usize,
}

impl MutualCascade {
    /// The surviving mutual component of each layer (`[self, other]`).
    #[must_use]
    pub fn layers(&self) -> &[Reach; 2] {
        &self.layers
    }

    /// The number of fixed-point iterations the cascade took.
    #[must_use]
    pub fn iterations(&self) -> usize {
        self.iterations
    }
}

/// A typed trust/dependency graph over a CSR topology.
///
/// Construction tier: [`TrustGraph::new`] is the only public constructor.
/// It validates endpoints and weights, and aligns the per-edge metadata with
/// the CSR target order (the same stable counting sort `math-graph` uses),
/// so the metadata slices are positionally consistent with
/// [`TrustGraph::neighbors`] by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustGraph {
    graph: CsrGraph,
    reverse: CsrGraph,
    nodes: Vec<NodeKind>,
    meta: Vec<EdgeMeta>,
    offsets: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EdgeMeta {
    kind: EdgeKind,
    weight: u32,
}

// construction indexes offsets/cursor with validated endpoints and
// meta with cursor positions bounded by the edge count: all bounds hold
// by the counting-sort arithmetic
#[allow(clippy::indexing_slicing)]
impl TrustGraph {
    /// Build a trust graph over `nodes` from typed `edges`.
    ///
    /// # Errors
    /// [`SecError::Empty`] when `nodes` is empty, [`SecError::OutOfRange`]
    /// naming the first edge with an out-of-range endpoint, or
    /// [`SecError::ZeroWeight`] naming the first edge with weight 0.
    pub fn new(nodes: &[NodeKind], edges: &[TypedEdge]) -> Result<Self, SecError> {
        if nodes.is_empty() {
            return Err(SecError::Empty);
        }
        let n = nodes.len();
        for (index, edge) in edges.iter().enumerate() {
            if edge.from >= n {
                return Err(SecError::OutOfRange {
                    index,
                    vertex: edge.from,
                    n,
                });
            }
            if edge.to >= n {
                return Err(SecError::OutOfRange {
                    index,
                    vertex: edge.to,
                    n,
                });
            }
            if edge.weight == 0 {
                return Err(SecError::ZeroWeight { index });
            }
        }
        let raw: Vec<Edge> = edges.iter().map(|e| Edge::new(e.from, e.to)).collect();
        let graph = CsrGraph::from_edges(n, &raw).map_err(|err| match err {
            GraphError::OutOfRange { index, vertex, n } => {
                SecError::OutOfRange { index, vertex, n }
            }
            GraphError::Empty => SecError::Empty,
        })?;
        let reversed: Vec<Edge> = edges.iter().map(|e| Edge::new(e.to, e.from)).collect();
        let reverse = CsrGraph::from_edges(n, &reversed).map_err(|err| match err {
            GraphError::OutOfRange { index, vertex, n } => {
                SecError::OutOfRange { index, vertex, n }
            }
            GraphError::Empty => SecError::Empty,
        })?;
        // the same stable counting sort as CsrGraph::from_edges, so meta
        // positions match the CSR target positions exactly
        let mut offsets = vec![0usize; n + 1];
        for edge in edges {
            offsets[edge.from + 1] += 1;
        }
        for i in 0..n {
            offsets[i + 1] += offsets[i];
        }
        let mut cursor: Vec<usize> = offsets.iter().take(n).copied().collect();
        let mut meta = vec![
            EdgeMeta {
                kind: EdgeKind::Trust,
                weight: 1,
            };
            edges.len()
        ];
        for edge in edges {
            let position = cursor[edge.from];
            cursor[edge.from] += 1;
            meta[position] = EdgeMeta {
                kind: edge.kind,
                weight: edge.weight,
            };
        }
        Ok(Self {
            graph,
            reverse,
            nodes: nodes.to_vec(),
            meta,
            offsets,
        })
    }

    /// Node count.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Edge count.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.meta.len()
    }

    /// The kind of node `v`, or `None` when out of range.
    #[must_use]
    pub fn node_kind(&self, v: usize) -> Option<NodeKind> {
        self.nodes.get(v).copied()
    }

    /// The out-neighbors of `v` (CSR slice; no allocation). Out-of-range
    /// ids read as an empty slice.
    #[must_use]
    pub fn neighbors(&self, v: usize) -> &[usize] {
        if v < self.node_count() {
            self.graph.neighbors(v)
        } else {
            &[]
        }
    }

    /// The out-edges of `v` with their kind and weight. Out-of-range ids
    /// read as an empty iterator.
    pub fn out_edges(&self, v: usize) -> impl Iterator<Item = OutEdge> + '_ {
        let range = match (self.offsets.get(v), self.offsets.get(v + 1)) {
            (Some(&start), Some(&end)) => start..end,
            _ => 0..0,
        };
        let meta: &[EdgeMeta] = match self.meta.get(range) {
            Some(slice) => slice,
            None => &[],
        };
        self.neighbors(v)
            .iter()
            .copied()
            .zip(meta.iter().copied())
            .map(|(to, m)| OutEdge {
                to,
                kind: m.kind,
                weight: m.weight,
            })
    }

    /// Every edge of the graph, reconstructed from the CSR (grouped by
    /// source, targets in insertion order).
    #[must_use]
    pub fn edges(&self) -> Vec<TypedEdge> {
        let mut edges = Vec::with_capacity(self.edge_count());
        for from in 0..self.node_count() {
            for out in self.out_edges(from) {
                edges.push(TypedEdge::new(from, out.to, out.kind, out.weight));
            }
        }
        edges
    }

    /// The disjoint union of two trust graphs: `other`'s node ids shift by
    /// `self.node_count()`. The merge is the identity for every read
    /// (L-2): blast radii, core numbers, and attack paths are those of the
    /// parts.
    ///
    /// # Errors
    /// Only when a part is invalid, which cannot happen for constructed
    /// graphs; the result is returned as a `Result` rather than panicking.
    pub fn merged_disjoint(&self, other: &Self) -> Result<Self, SecError> {
        let shift = self.node_count();
        let mut nodes = self.nodes.clone();
        nodes.extend_from_slice(&other.nodes);
        let mut edges = self.edges();
        for edge in other.edges() {
            edges.push(TypedEdge::new(
                edge.from + shift,
                edge.to + shift,
                edge.kind,
                edge.weight,
            ));
        }
        Self::new(&nodes, &edges)
    }

    /// Reverse reachability from `compromised`: every node that reaches it
    /// (catalog X-3, blast radius).
    #[must_use]
    pub fn blast_radius(&self, compromised: usize) -> Reach {
        let total = self.node_count();
        if compromised >= total {
            return Reach::over(vec![false; total]);
        }
        Reach::over(bfs_reach(&self.reverse, &[compromised], total))
    }

    /// Reverse reachability from a failed set: the shared-dependency domain
    /// that fails together (catalog X-5, common-cause correlation; the same
    /// math as X-3).
    #[must_use]
    pub fn common_cause(&self, failed: &[usize]) -> Reach {
        let total = self.node_count();
        Reach::over(bfs_reach(&self.reverse, failed, total))
    }

    /// The minimum-cost attack path from any entry point to any asset
    /// (catalog X-2), by multi-source Dijkstra over the weighted CSR.
    /// Ties break toward the smaller asset id and then the smaller
    /// predecessor id, so the result is deterministic.
    #[must_use]
    pub fn min_attack_path(&self, entries: &[usize], assets: &[usize]) -> Option<AttackPath> {
        let n = self.node_count();
        if entries.is_empty() || assets.is_empty() {
            return None;
        }
        let mut dist = vec![u64::MAX; n];
        let mut prev = vec![usize::MAX; n];
        let mut heap = BinaryHeap::new();
        for &entry in entries {
            if entry < n && dist[entry] != 0 {
                dist[entry] = 0;
                prev[entry] = entry;
                heap.push(Reverse((0u64, entry)));
            }
        }
        while let Some(Reverse((d, v))) = heap.pop() {
            if d > dist[v] {
                continue;
            }
            for edge in self.out_edges(v) {
                let next = d.saturating_add(u64::from(edge.weight));
                if next < dist[edge.to] {
                    dist[edge.to] = next;
                    prev[edge.to] = v;
                    heap.push(Reverse((next, edge.to)));
                }
            }
        }
        let mut best: Option<usize> = None;
        for &asset in assets {
            if asset >= n || dist[asset] == u64::MAX {
                continue;
            }
            let better = match best {
                Some(current) => (dist[asset], asset) < (dist[current], current),
                None => true,
            };
            if better {
                best = Some(asset);
            }
        }
        let target = best?;
        let mut vertices = vec![target];
        let mut current = target;
        while prev[current] != current {
            current = prev[current];
            if current == usize::MAX {
                return None;
            }
            vertices.push(current);
        }
        vertices.reverse();
        Some(AttackPath {
            cost: dist[target],
            vertices,
            graph_nodes: n,
        })
    }

    /// The privilege-escalation surface reachable from `entries` (catalog
    /// X-4): nodes reachable from the entries using only
    /// [`EdgeKind::Escalation`] edges.
    #[must_use]
    pub fn escalation_surface(&self, entries: &[usize]) -> Reach {
        let total = self.node_count();
        let mut seen = vec![false; total];
        let mut queue: Vec<usize> = Vec::new();
        for &entry in entries {
            if entry < total && !seen[entry] {
                seen[entry] = true;
                queue.push(entry);
            }
        }
        let mut head = 0usize;
        while head < queue.len() {
            let v = queue[head];
            head += 1;
            for edge in self.out_edges(v) {
                if edge.kind == EdgeKind::Escalation && !seen[edge.to] {
                    seen[edge.to] = true;
                    queue.push(edge.to);
                }
            }
        }
        Reach::over(seen)
    }

    /// The core number of every node (catalog X-8): the largest `k` such
    /// that the node survives k-core peeling of the undirected projection.
    /// Each directed edge (self-loops excluded) adds one to both endpoints'
    /// degree, so parallel edges count as parallel.
    #[must_use]
    pub fn k_core(&self) -> Vec<usize> {
        let n = self.node_count();
        let mut degree = vec![0usize; n];
        for v in 0..n {
            for edge in self.out_edges(v) {
                if edge.to != v {
                    degree[v] += 1;
                    degree[edge.to] += 1;
                }
            }
        }
        let mut removed = vec![false; n];
        let mut core = vec![0usize; n];
        let mut heap = BinaryHeap::new();
        for (v, &d) in degree.iter().enumerate() {
            heap.push(Reverse((d, v)));
        }
        while let Some(Reverse((d, v))) = heap.pop() {
            if removed[v] || d != degree[v] {
                continue;
            }
            removed[v] = true;
            core[v] = d;
            // the Batagelj-Zaversnik rule: only neighbors whose degree is
            // STRICTLY greater than the removed node's are pulled down, so a
            // dense core is never dissolved by its own peeling order
            for &u in self.graph.neighbors(v) {
                if u != v && !removed[u] && degree[u] > d {
                    degree[u] -= 1;
                    heap.push(Reverse((degree[u], u)));
                }
            }
            for &u in self.reverse.neighbors(v) {
                if u != v && !removed[u] && degree[u] > d {
                    degree[u] -= 1;
                    heap.push(Reverse((degree[u], u)));
                }
            }
        }
        core
    }

    /// The graph's degeneracy: the largest core number.
    #[must_use]
    pub fn degeneracy(&self) -> usize {
        self.k_core().into_iter().max().unwrap_or(0)
    }

    /// The k-core cascade (catalog X-8): remove `seeds`, then repeatedly
    /// prune nodes of remaining degree below `k`. The survivors are the
    /// k-core of the seeded graph; `k = 0` never prunes.
    #[must_use]
    pub fn k_core_cascade(&self, k: usize, seeds: &[usize]) -> Cascade {
        let n = self.node_count();
        let mut active = vec![true; n];
        for &seed in seeds {
            if seed < n {
                active[seed] = false;
            }
        }
        let mut degree = vec![0usize; n];
        for v in 0..n {
            if !active[v] {
                continue;
            }
            for edge in self.out_edges(v) {
                if edge.to != v && active[edge.to] {
                    degree[v] += 1;
                    degree[edge.to] += 1;
                }
            }
        }
        let mut queue: Vec<usize> = (0..n).filter(|&v| active[v] && degree[v] < k).collect();
        let mut head = 0usize;
        while head < queue.len() {
            let v = queue[head];
            head += 1;
            if !active[v] || degree[v] >= k {
                continue;
            }
            active[v] = false;
            for &u in self.graph.neighbors(v) {
                if u != v && active[u] {
                    degree[u] -= 1;
                    if degree[u] < k {
                        queue.push(u);
                    }
                }
            }
            for &u in self.reverse.neighbors(v) {
                if u != v && active[u] {
                    degree[u] -= 1;
                    if degree[u] < k {
                        queue.push(u);
                    }
                }
            }
        }
        let survivors = (0..n).filter(|&v| active[v]).collect();
        let removed = (0..n).filter(|&v| !active[v]).collect();
        Cascade {
            survivors,
            removed,
            total: n,
        }
    }

    /// The cascade onset threshold (catalog X-8): the smallest seed count
    /// that collapses the k-core, searching seed sets up to `max_seeds`.
    /// Exact and deterministic; the search is exponential in the worst
    /// case, so callers bound it with `max_seeds`. Returns `None` when no
    /// set within the bound collapses the core.
    #[must_use]
    pub fn cascade_threshold(&self, k: usize, max_seeds: usize) -> Option<usize> {
        let core = self.k_core();
        let candidates: Vec<usize> = (0..self.node_count()).filter(|&v| core[v] >= k).collect();
        let limit = max_seeds.min(candidates.len());
        for size in 0..=limit {
            let mut chosen = Vec::with_capacity(size);
            if self.seed_search(k, &candidates, &mut chosen, 0, size) {
                return Some(size);
            }
        }
        None
    }

    fn seed_search(
        &self,
        k: usize,
        candidates: &[usize],
        chosen: &mut Vec<usize>,
        start: usize,
        remaining: usize,
    ) -> bool {
        if remaining == 0 {
            return self.k_core_cascade(k, chosen).collapsed();
        }
        for i in start..candidates.len() {
            chosen.push(candidates[i]);
            if self.seed_search(k, candidates, chosen, i + 1, remaining - 1) {
                return true;
            }
            chosen.pop();
        }
        false
    }

    /// The mutual giant components of a two-layer interdependent cascade
    /// (catalog X-7, Buldyrev): nodes survive only while they are in their
    /// layer's giant component and their coupling partner survives in the
    /// other layer. `coupling` pairs `(self node, other node)`; a node with
    /// no pair has no external dependency. Iterates to the greatest fixed
    /// point.
    #[must_use]
    pub fn interdependent_cascade(
        &self,
        other: &Self,
        coupling: &[(usize, usize)],
        seeds_self: &[usize],
        seeds_other: &[usize],
    ) -> MutualCascade {
        let n_a = self.node_count();
        let n_b = other.node_count();
        let mut partner_a: Vec<Option<usize>> = vec![None; n_a];
        let mut partner_b: Vec<Option<usize>> = vec![None; n_b];
        for &(a, b) in coupling {
            if a < n_a && b < n_b && partner_a[a].is_none() && partner_b[b].is_none() {
                partner_a[a] = Some(b);
                partner_b[b] = Some(a);
            }
        }
        let mut alive_a = vec![true; n_a];
        let mut alive_b = vec![true; n_b];
        for &seed in seeds_self {
            if seed < n_a {
                alive_a[seed] = false;
            }
        }
        for &seed in seeds_other {
            if seed < n_b {
                alive_b[seed] = false;
            }
        }
        let mut iterations = 0usize;
        loop {
            iterations += 1;
            let mut candidate_a = alive_a.clone();
            for (a, partner) in partner_a.iter().enumerate() {
                if let Some(b) = *partner {
                    if !alive_b[b] {
                        candidate_a[a] = false;
                    }
                }
            }
            let giant_a = giant_component(&self.graph, &self.reverse, &candidate_a);
            let mut candidate_b = alive_b.clone();
            for (b, partner) in partner_b.iter().enumerate() {
                if let Some(a) = *partner {
                    if !giant_a[a] {
                        candidate_b[b] = false;
                    }
                }
            }
            let giant_b = giant_component(&other.graph, &other.reverse, &candidate_b);
            let mut next_a = giant_a;
            for (a, partner) in partner_a.iter().enumerate() {
                if let Some(b) = *partner {
                    if !giant_b[b] {
                        next_a[a] = false;
                    }
                }
            }
            let settled = next_a == alive_a && giant_b == alive_b;
            alive_a = next_a;
            alive_b = giant_b;
            if settled {
                break;
            }
        }
        MutualCascade {
            layers: [Reach::over(alive_a), Reach::over(alive_b)],
            iterations,
        }
    }
}

// BFS indexing: starts are filtered to < total == graph.len(), and CSR
// targets are validated < n, so seen[..] is always in bounds
#[allow(clippy::indexing_slicing)]
fn bfs_reach(graph: &CsrGraph, starts: &[usize], total: usize) -> Vec<bool> {
    let mut seen = vec![false; total];
    let mut queue: Vec<usize> = Vec::new();
    for &start in starts {
        if start < total && !seen[start] {
            seen[start] = true;
            queue.push(start);
        }
    }
    let mut head = 0usize;
    while head < queue.len() {
        let v = queue[head];
        head += 1;
        for &next in graph.neighbors(v) {
            if !seen[next] {
                seen[next] = true;
                queue.push(next);
            }
        }
    }
    seen
}

// BFS indexing: every visited id comes from a validated CSR target < n,
// and alive/seen are length n
#[allow(clippy::indexing_slicing)]
fn giant_component(graph: &CsrGraph, reverse: &CsrGraph, alive: &[bool]) -> Vec<bool> {
    let n = graph.len();
    let mut seen = vec![false; n];
    let mut best: Vec<usize> = Vec::new();
    for start in 0..n {
        if !alive[start] || seen[start] {
            continue;
        }
        let mut component = Vec::new();
        let mut queue = vec![start];
        seen[start] = true;
        let mut head = 0usize;
        while head < queue.len() {
            let v = queue[head];
            head += 1;
            component.push(v);
            for &next in graph.neighbors(v) {
                if alive[next] && !seen[next] {
                    seen[next] = true;
                    queue.push(next);
                }
            }
            for &next in reverse.neighbors(v) {
                if alive[next] && !seen[next] {
                    seen[next] = true;
                    queue.push(next);
                }
            }
        }
        if component.len() > best.len() {
            best = component;
        }
    }
    let mut flags = vec![false; n];
    for v in best {
        flags[v] = true;
    }
    flags
}
