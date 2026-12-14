//! Advisories and the version algebra behind the `VersionNotInLock`
//! verdict.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// A comparable semantic version triple.
///
/// Only the numeric `major.minor.patch` core participates in ordering. A
/// pre-release or build suffix (`-alpha.1`, `+build`) is accepted and
/// ignored, so this type never claims pre-release precedence; lock views
/// hold concrete resolved versions, where that distinction does not decide
/// reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    /// A version triple.
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse `major.minor.patch`, ignoring any `-pre` or `+build` suffix.
    ///
    /// Returns `None` unless all three components are present and numeric
    /// (`1.2` and `1.2.3.4` are both refused).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let core = text.split(['-', '+']).next().unwrap_or(text);
        let mut parts = core.split('.');
        let major: u64 = parts.next()?.parse().ok()?;
        let minor: u64 = parts.next()?.parse().ok()?;
        let patch: u64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A half-open version interval: `lower <= v < upper`, unbounded above when
/// `upper` is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionRange {
    lower: Version,
    upper: Option<Version>,
}

impl VersionRange {
    /// `[lower, upper)`.
    #[must_use]
    pub const fn bounded(lower: Version, upper: Version) -> Self {
        Self {
            lower,
            upper: Some(upper),
        }
    }

    /// `[lower, infinity)`.
    #[must_use]
    pub const fn at_least(lower: Version) -> Self {
        Self { lower, upper: None }
    }

    /// `[0.0.0, upper)`.
    #[must_use]
    pub const fn below(upper: Version) -> Self {
        Self {
            lower: Version::new(0, 0, 0),
            upper: Some(upper),
        }
    }

    /// Whether `version` lies in the interval.
    #[must_use]
    pub fn contains(&self, version: &Version) -> bool {
        *version >= self.lower && self.upper.is_none_or(|upper| *version < upper)
    }

    /// The inclusive lower bound.
    #[must_use]
    pub const fn lower(&self) -> Version {
        self.lower
    }

    /// The exclusive upper bound, if any.
    #[must_use]
    pub const fn upper(&self) -> Option<Version> {
        self.upper
    }
}

/// A vulnerability advisory applied to one package: the RUSTSEC shape of
/// id, package, affected version ranges, and title.
///
/// The optional feature gate records which package features must be enabled
/// for the vulnerable code path to be live. It is advisory metadata only: a
/// path is decided `FeatureDisabled` only when the lock view also declares
/// the feature disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    id: String,
    package: String,
    versions_affected: Vec<VersionRange>,
    title: String,
    gated_on: Vec<String>,
}

impl Advisory {
    /// A new advisory with no feature gate.
    #[must_use]
    pub fn new(id: &str, package: &str, versions_affected: &[VersionRange], title: &str) -> Self {
        Self {
            id: String::from(id),
            package: String::from(package),
            versions_affected: versions_affected.to_vec(),
            title: String::from(title),
            gated_on: Vec::new(),
        }
    }

    /// Declare the package features that gate the vulnerable code path
    /// (builder form). Sorted and deduplicated.
    #[must_use]
    pub fn gated_on(mut self, features: &[&str]) -> Self {
        self.gated_on = features
            .iter()
            .map(|feature| String::from(*feature))
            .collect();
        self.gated_on.sort();
        self.gated_on.dedup();
        self
    }

    /// The advisory id (conventionally `RUSTSEC-YYYY-NNNN`).
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The affected package name.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// The affected version ranges.
    #[must_use]
    pub fn versions_affected(&self) -> &[VersionRange] {
        &self.versions_affected
    }

    /// The advisory title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The features that gate the vulnerable code path, sorted.
    #[must_use]
    pub fn gated_on_features(&self) -> &[String] {
        &self.gated_on
    }

    /// Whether `version` falls in any affected range.
    #[must_use]
    pub fn affects(&self, version: &Version) -> bool {
        self.versions_affected
            .iter()
            .any(|range| range.contains(version))
    }
}
