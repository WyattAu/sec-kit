//! Reachability verdicts and decision records.
//!
//! # The verdict lattice
//!
//! Verdicts are totally ordered, weakest to strongest:
//!
//! ```text
//! VersionNotInLock < FeatureDisabled < DeadCode < PathAbsent < Reachable
//! ```
//!
//! A merge keeps the strongest verdict, so a reachable decision is never
//! hidden by an exculpating one. Among unreachable reasons the order is
//! the amount of residual doubt each leaves: a version mismatch is the most
//! decisive fact, a missing path is the least.

use crate::advisory::Advisory;
use alloc::string::String;
use alloc::vec::Vec;
use sec_graph::EdgeKind;

/// Why an advisory was decided unreachable.
///
/// The declaration order is the lattice order (the derived `Ord`), from the
/// most decisive exculpation to the least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnreachableReason {
    /// The locked version is outside the advisory's affected ranges (or the
    /// package is not in the lock view at all): the vulnerable version is
    /// not the locked one (the dalek-D2 shape: a 3.x advisory against a 4.x
    /// lock).
    VersionNotInLock,
    /// A feature the advisory declares as gating the vulnerable path is
    /// declared disabled in the lock view.
    FeatureDisabled,
    /// The package node is dead: no node at all reaches it.
    DeadCode,
    /// The package node exists and other nodes reach it, but no entry
    /// point does.
    PathAbsent,
}

impl UnreachableReason {
    /// Position in the verdict lattice (higher wins a merge).
    fn rank(self) -> u8 {
        match self {
            Self::VersionNotInLock => 0,
            Self::FeatureDisabled => 1,
            Self::DeadCode => 2,
            Self::PathAbsent => 3,
        }
    }
}

/// The decision for one advisory: reachable, or unreachable for a recorded
/// reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// An entry point reaches the advisory's package node.
    Reachable,
    /// No entry point reaches it, for the recorded reason.
    Unreachable {
        /// Why the advisory was decided unreachable.
        why: UnreachableReason,
    },
}

impl Verdict {
    /// An unreachable verdict with its reason.
    #[must_use]
    pub fn unreachable(why: UnreachableReason) -> Self {
        Self::Unreachable { why }
    }

    /// True for [`Verdict::Reachable`].
    #[must_use]
    pub fn is_reachable(self) -> bool {
        matches!(self, Self::Reachable)
    }

    /// The unreachable reason, if any.
    #[must_use]
    pub fn reason(self) -> Option<UnreachableReason> {
        match self {
            Self::Reachable => None,
            Self::Unreachable { why } => Some(why),
        }
    }

    /// Position in the verdict lattice (higher wins a merge).
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Reachable => 4,
            Self::Unreachable { why } => why.rank(),
        }
    }
}

/// One step of a reachability witness: a node, and the edge traversed to
/// reach it (`None` for the path's start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceStep {
    node: usize,
    edge: Option<EdgeKind>,
}

impl EvidenceStep {
    /// The start of a witness: an entry node reached through no edge.
    #[must_use]
    pub fn start(node: usize) -> Self {
        Self { node, edge: None }
    }

    /// A hop: `node` reached through an edge of `edge` kind.
    #[must_use]
    pub fn hop(node: usize, edge: EdgeKind) -> Self {
        Self {
            node,
            edge: Some(edge),
        }
    }

    /// The reached node.
    #[must_use]
    pub fn node(&self) -> usize {
        self.node
    }

    /// The edge traversed to reach the node, if any.
    #[must_use]
    pub fn edge(&self) -> Option<EdgeKind> {
        self.edge
    }
}

/// A reachability decision record: one gate-able record per advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityRecord {
    advisory: Advisory,
    verdict: Verdict,
    evidence: Vec<EvidenceStep>,
    decided_at_notes: String,
    graph_nodes: usize,
}

impl ReachabilityRecord {
    /// A decision record.
    ///
    /// `decided_at_notes` is caller or procedure context, never a clock
    /// read: a record is a pure function of its inputs.
    #[must_use]
    pub fn new(
        advisory: Advisory,
        verdict: Verdict,
        evidence: Vec<EvidenceStep>,
        decided_at_notes: &str,
        graph_nodes: usize,
    ) -> Self {
        Self {
            advisory,
            verdict,
            evidence,
            decided_at_notes: String::from(decided_at_notes),
            graph_nodes,
        }
    }

    /// The advisory this record decides.
    #[must_use]
    pub fn advisory(&self) -> &Advisory {
        &self.advisory
    }

    /// The verdict.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// The witness: the shortest path for a reachable verdict, empty
    /// otherwise.
    #[must_use]
    pub fn evidence(&self) -> &[EvidenceStep] {
        &self.evidence
    }

    /// The notes the decision was made with.
    #[must_use]
    pub fn notes(&self) -> &str {
        &self.decided_at_notes
    }

    /// The node count of the graph the decision ran over (L-4).
    #[must_use]
    pub fn graph_nodes(&self) -> usize {
        self.graph_nodes
    }

    /// True when the advisory was decided reachable.
    #[must_use]
    pub fn is_reachable(&self) -> bool {
        self.verdict.is_reachable()
    }

    /// The lattice join of two records.
    ///
    /// The join is the maximum over the total order
    /// `(verdict rank, evidence, notes, graph nodes)`: the stronger verdict
    /// wins, and equal verdicts break ties deterministically on the witness
    /// and notes. It is commutative, associative, and idempotent (L-2). The
    /// advisory is carried by the winning record; merging records of
    /// different advisories is not meaningful.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        if self.order_key() >= other.order_key() {
            self.clone()
        } else {
            other.clone()
        }
    }

    fn order_key(&self) -> (u8, &[EvidenceStep], &str, usize) {
        (
            self.verdict.rank(),
            &self.evidence,
            &self.decided_at_notes,
            self.graph_nodes,
        )
    }
}
