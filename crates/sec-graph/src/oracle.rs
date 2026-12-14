//! Naive reference formulations: the forever-oracle (MS-9).
//!
//! Every reference here is a deliberately different formulation than the
//! optimized kernel it checks: Warshall closure over an adjacency matrix
//! instead of BFS over CSR, Bellman-Ford relaxation instead of Dijkstra,
//! exhaustive peeling instead of the bucket heap, and subset enumeration
//! instead of the bounded seed search. A bug in one formulation cannot
//! mirror into the other. Do not optimize this module; do not delete it.
#![allow(clippy::indexing_slicing)] // matrix indexing IS the algorithm

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

/// The reflexive-transitive closure of an edge list over `n` nodes, by
/// Warshall's algorithm over an adjacency matrix. `m[u * n + v]` is true
/// when `v` is reachable from `u` (reflexive: every node reaches itself).
#[must_use]
// matrix indexing IS the algorithm; endpoints are validated on entry
#[allow(clippy::indexing_slicing)]
pub fn naive_closure(n: usize, edges: &[(usize, usize)]) -> Vec<bool> {
    let mut m = vec![false; n * n];
    for i in 0..n {
        m[i * n + i] = true;
    }
    for &(from, to) in edges {
        if from < n && to < n {
            m[from * n + to] = true;
        }
    }
    for k in 0..n {
        for i in 0..n {
            if m[i * n + k] {
                for j in 0..n {
                    if m[k * n + j] {
                        m[i * n + j] = true;
                    }
                }
            }
        }
    }
    m
}

/// Blast radius by closure column: `y` is in the radius of `x` exactly
/// when `y` reaches `x` (the reverse-reachability definition, computed by
/// forward closure instead of reverse BFS).
#[must_use]
pub fn naive_blast_radius(n: usize, edges: &[(usize, usize)], x: usize) -> Vec<bool> {
    let m = naive_closure(n, edges);
    (0..n).map(|y| x < n && m[y * n + x]).collect()
}

/// Reachability from a start set by recursive depth-first search (the
/// naive form of the queue-based BFS).
#[must_use]
pub fn naive_reach(n: usize, edges: &[(usize, usize)], starts: &[usize]) -> Vec<bool> {
    fn visit(v: usize, edges: &[(usize, usize)], seen: &mut [bool]) {
        if v >= seen.len() || seen[v] {
            return;
        }
        seen[v] = true;
        for &(from, to) in edges {
            if from == v {
                visit(to, edges, seen);
            }
        }
    }
    let mut seen = vec![false; n];
    for &start in starts {
        visit(start, edges, &mut seen);
    }
    seen
}

/// Minimum attack-path cost by Bellman-Ford relaxation over the raw
/// weighted edge list (`None` when no asset is reachable from any entry).
#[must_use]
// relaxation indexes dist by validated endpoints
#[allow(clippy::indexing_slicing)]
pub fn naive_min_attack_path(
    n: usize,
    edges: &[(usize, usize, u32)],
    entries: &[usize],
    assets: &[usize],
) -> Option<u64> {
    let mut dist = vec![u64::MAX; n];
    for &entry in entries {
        if entry < n {
            dist[entry] = 0;
        }
    }
    for _ in 0..n.saturating_sub(1) {
        let mut changed = false;
        for &(u, v, w) in edges {
            if u < n && v < n && dist[u] != u64::MAX {
                let next = dist[u].saturating_add(u64::from(w));
                if next < dist[v] {
                    dist[v] = next;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    assets
        .iter()
        .filter(|&&a| a < n)
        .map(|&a| dist[a])
        .filter(|&d| d != u64::MAX)
        .min()
}

/// Core numbers by exhaustive peeling: for every `k`, repeatedly delete
/// nodes of current degree below `k`; a node's core number is the largest
/// `k` at which it survives. Undirected multigraph projection, self-loops
/// ignored (the documented definition).
#[must_use]
// matrix indexing IS the algorithm; endpoints are range-checked
#[allow(clippy::indexing_slicing)]
pub fn naive_k_core(n: usize, edges: &[(usize, usize)]) -> Vec<usize> {
    let mut adjacency = vec![0usize; n * n];
    for &(u, v) in edges {
        if u < n && v < n && u != v {
            adjacency[u * n + v] += 1;
            adjacency[v * n + u] += 1;
        }
    }
    let mut core = vec![0usize; n];
    // parallel edges count in the projection, so a core number can exceed n
    let max_degree = (0..n)
        .map(|v| (0..n).map(|u| adjacency[v * n + u]).sum::<usize>())
        .max()
        .unwrap_or(0);
    for k in 1..=max_degree {
        let mut alive = vec![true; n];
        loop {
            let mut removed_any = false;
            for v in 0..n {
                if !alive[v] {
                    continue;
                }
                let degree: usize = (0..n)
                    .filter(|&u| alive[u])
                    .map(|u| adjacency[v * n + u])
                    .sum();
                if degree < k {
                    alive[v] = false;
                    removed_any = true;
                }
            }
            if !removed_any {
                break;
            }
        }
        for v in 0..n {
            if alive[v] {
                core[v] = k;
            }
        }
    }
    core
}

/// The survivors of a k-core cascade by exhaustive peeling (the naive
/// form of the queue-based simulation).
#[must_use]
pub fn naive_cascade_survivors(
    n: usize,
    edges: &[(usize, usize)],
    k: usize,
    seeds: &[usize],
) -> Vec<bool> {
    survivors(n, edges, k, seeds)
}

/// The smallest seed count that collapses the k-core, by enumerating every
/// subset up to `max_seeds` (exponential; the naive form of the bounded
/// seed search).
#[must_use]
pub fn naive_cascade_threshold(
    n: usize,
    edges: &[(usize, usize)],
    k: usize,
    max_seeds: usize,
) -> Option<usize> {
    let limit = max_seeds.min(n);
    for size in 0..=limit {
        for mask in 0u64..(1u64 << n) {
            if mask.count_ones() as usize != size {
                continue;
            }
            let seeds: Vec<usize> = (0..n).filter(|&v| mask & (1 << v) != 0).collect();
            if !survivors(n, edges, k, &seeds).iter().any(|&alive| alive) {
                return Some(size);
            }
        }
    }
    None
}

// peeling indexes alive/adjacency over n
#[allow(clippy::indexing_slicing)]
fn survivors(n: usize, edges: &[(usize, usize)], k: usize, seeds: &[usize]) -> Vec<bool> {
    let mut adjacency = vec![0usize; n * n];
    for &(u, v) in edges {
        if u < n && v < n && u != v {
            adjacency[u * n + v] += 1;
            adjacency[v * n + u] += 1;
        }
    }
    let mut alive = vec![true; n];
    for &seed in seeds {
        if seed < n {
            alive[seed] = false;
        }
    }
    loop {
        let mut removed_any = false;
        for v in 0..n {
            if !alive[v] {
                continue;
            }
            let degree: usize = (0..n)
                .filter(|&u| alive[u])
                .map(|u| adjacency[v * n + u])
                .sum();
            if degree < k {
                alive[v] = false;
                removed_any = true;
            }
        }
        if !removed_any {
            return alive;
        }
    }
}

/// The largest weakly connected component of the alive subgraph, by
/// Warshall closure over the SYMMETRIC edge relation (weak connectivity)
/// instead of BFS over forward plus reverse adjacency. Ties break toward
/// the smallest node.
#[must_use]
// matrix indexing IS the algorithm
#[allow(clippy::indexing_slicing)]
pub fn naive_giant_component(n: usize, edges: &[(usize, usize)], alive: &[bool]) -> Vec<bool> {
    let symmetric: Vec<(usize, usize)> = edges
        .iter()
        .filter(|&&(u, v)| {
            u < n && v < n && u < alive.len() && v < alive.len() && alive[u] && alive[v]
        })
        .flat_map(|&(u, v)| [(u, v), (v, u)])
        .collect();
    let m = naive_closure(n, &symmetric);
    let mut best: Vec<usize> = Vec::new();
    for start in 0..n {
        if start >= alive.len() || !alive[start] {
            continue;
        }
        let component: Vec<usize> = (0..n)
            .filter(|&u| u < alive.len() && alive[u] && m[start * n + u])
            .collect();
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

/// The mutual giant components of a two-layer cascade, computed with the
/// closure-based giant component above (the naive form of the fixed-point
/// iteration; the iteration scheme itself is the documented definition).
#[must_use]
pub fn naive_interdependent(
    n_a: usize,
    edges_a: &[(usize, usize)],
    n_b: usize,
    edges_b: &[(usize, usize)],
    coupling: &[(usize, usize)],
    seeds_a: &[usize],
    seeds_b: &[usize],
) -> (Vec<bool>, Vec<bool>) {
    let mut partner_a = vec![None; n_a];
    let mut partner_b = vec![None; n_b];
    for &(a, b) in coupling {
        if a < n_a && b < n_b && partner_a[a].is_none() && partner_b[b].is_none() {
            partner_a[a] = Some(b);
            partner_b[b] = Some(a);
        }
    }
    let mut alive_a = vec![true; n_a];
    let mut alive_b = vec![true; n_b];
    for &seed in seeds_a {
        if seed < n_a {
            alive_a[seed] = false;
        }
    }
    for &seed in seeds_b {
        if seed < n_b {
            alive_b[seed] = false;
        }
    }
    loop {
        let mut candidate_a = alive_a.clone();
        for (a, partner) in partner_a.iter().enumerate() {
            if let Some(b) = *partner {
                if !alive_b[b] {
                    candidate_a[a] = false;
                }
            }
        }
        let giant_a = naive_giant_component(n_a, edges_a, &candidate_a);
        let mut candidate_b = alive_b.clone();
        for (b, partner) in partner_b.iter().enumerate() {
            if let Some(a) = *partner {
                if !giant_a[a] {
                    candidate_b[b] = false;
                }
            }
        }
        let giant_b = naive_giant_component(n_b, edges_b, &candidate_b);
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
            return (alive_a, alive_b);
        }
    }
}
