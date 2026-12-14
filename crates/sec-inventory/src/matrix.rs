//! The unauthenticated-entry matrix (catalog X-1).

use crate::inventory::{EntryPoint, Inventory, Method};
use alloc::string::String;
use alloc::vec::Vec;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Parse a severity token, case-insensitively.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// The severity as a lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A finding: an internet-facing route+method with no authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    route: String,
    method: Method,
    severity: Severity,
}

impl Finding {
    /// Build the finding for one method of an unauthenticated entry.
    fn new(entry: &EntryPoint, method: &Method) -> Self {
        Self {
            route: String::from(entry.route()),
            method: method.clone(),
            severity: severity_for(method),
        }
    }

    /// The affected route.
    #[must_use]
    pub fn route(&self) -> &str {
        &self.route
    }

    /// The affected method.
    #[must_use]
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The finding severity.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }
}

/// One matrix row: an entry point, whether it is internet-facing, and
/// its findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRow {
    entry: EntryPoint,
    internet_facing: bool,
    findings: Vec<Finding>,
}

impl MatrixRow {
    /// The entry point this row crosses.
    #[must_use]
    pub fn entry(&self) -> &EntryPoint {
        &self.entry
    }

    /// Whether the entry is internet-facing.
    #[must_use]
    pub fn internet_facing(&self) -> bool {
        self.internet_facing
    }

    /// The findings for this entry (one per method).
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// True when the entry is internet-facing and unauthenticated.
    #[must_use]
    pub fn flagged(&self) -> bool {
        !self.findings.is_empty()
    }

    /// True when the entry declares no authentication.
    #[must_use]
    pub fn unauthenticated(&self) -> bool {
        self.entry.auth().is_unauthenticated()
    }
}

/// The unauthenticated-entry matrix: every entry point crossed with its
/// declared authentication, flagging internet-facing surfaces that
/// declare [`crate::AuthKind::None`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnauthenticatedMatrix {
    rows: Vec<MatrixRow>,
    internet_facing: usize,
    findings: usize,
    methods: usize,
}

impl UnauthenticatedMatrix {
    /// Cross an inventory against an internet-facing predicate.
    ///
    /// A row is flagged exactly when the predicate is true and the
    /// entry's auth is [`crate::AuthKind::None`]; an entry declaring
    /// [`crate::AuthKind::Required`] is never flagged.
    #[must_use]
    pub fn cross<F>(inventory: &Inventory, mut internet_facing: F) -> Self
    where
        F: FnMut(&EntryPoint) -> bool,
    {
        let mut rows = Vec::with_capacity(inventory.len());
        let mut facing_count = 0usize;
        let mut finding_count = 0usize;
        let mut method_count = 0usize;
        for entry in inventory.entries() {
            let facing = internet_facing(entry);
            if facing {
                facing_count += 1;
            }
            let mut findings = Vec::new();
            for method in entry.methods() {
                method_count += 1;
                if facing && entry.auth().is_unauthenticated() {
                    findings.push(Finding::new(entry, method));
                    finding_count += 1;
                }
            }
            rows.push(MatrixRow {
                entry: entry.clone(),
                internet_facing: facing,
                findings,
            });
        }
        Self {
            rows,
            internet_facing: facing_count,
            findings: finding_count,
            methods: method_count,
        }
    }

    /// The rows, in inventory (route) order.
    #[must_use]
    pub fn rows(&self) -> &[MatrixRow] {
        &self.rows
    }

    /// Number of rows (one per entry).
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// True when the matrix has no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Number of internet-facing entries.
    #[must_use]
    pub fn internet_facing(&self) -> usize {
        self.internet_facing
    }

    /// Number of findings (flagged route+method pairs).
    #[must_use]
    pub fn findings(&self) -> usize {
        self.findings
    }

    /// Number of route+method pairs examined (the L-4 volume read).
    #[must_use]
    pub fn methods_examined(&self) -> usize {
        self.methods
    }

    /// Number of entries with at least one finding.
    #[must_use]
    pub fn flagged_entries(&self) -> usize {
        self.rows.iter().filter(|row| row.flagged()).count()
    }

    /// Findings as a fraction of examined route+method pairs, or `None`
    /// when nothing was examined (L-1: zero volume is marked, never
    /// presented as a number).
    #[must_use]
    pub fn finding_fraction(&self) -> Option<f64> {
        if self.methods == 0 {
            None
        } else {
            Some(self.findings as f64 / self.methods as f64)
        }
    }
}

/// State-changing methods are critical; every other method is high.
fn severity_for(method: &Method) -> Severity {
    match method {
        Method::Post | Method::Put | Method::Patch | Method::Delete => Severity::Critical,
        _ => Severity::High,
    }
}
