//! Entry points and the deduplicating inventory.

use crate::penthera::PentheraReport;
use crate::route::normalize_route;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// HTTP method of an entry point, normalized to uppercase.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// `OPTIONS`.
    Options,
    /// `TRACE`.
    Trace,
    /// `CONNECT`.
    Connect,
    /// Any method: an entry (or a penthera finding) that names no method.
    Any,
    /// A method outside the standard set, uppercase.
    Other(String),
}

impl Method {
    /// Parse a method token: trimmed and uppercased, with unknown tokens
    /// kept as [`Method::Other`] and an empty token read as
    /// [`Method::Any`].
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        let upper = token.trim().to_ascii_uppercase();
        let known = match upper.as_str() {
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "OPTIONS" => Some(Self::Options),
            "TRACE" => Some(Self::Trace),
            "CONNECT" => Some(Self::Connect),
            "" | "ANY" | "*" => Some(Self::Any),
            _ => None,
        };
        known.unwrap_or(Self::Other(upper))
    }

    /// The method as an uppercase token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
            Self::Any => "ANY",
            Self::Other(token) => token,
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declared authentication of an entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthKind {
    /// Authentication is required.
    Required,
    /// The route is reachable without authentication.
    None,
    /// Authentication is optional (some methods or paths enforce it).
    Optional,
    /// The source does not declare authentication.
    Unknown,
}

impl AuthKind {
    /// Parse an auth-state token; unrecognized tokens read as
    /// [`AuthKind::Unknown`] rather than guessing.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token.trim().to_ascii_lowercase().as_str() {
            "none" | "unauthenticated" | "anonymous" => Self::None,
            "required" | "authenticated" => Self::Required,
            "optional" => Self::Optional,
            _ => Self::Unknown,
        }
    }

    /// True only for an explicitly unauthenticated declaration. An
    /// unknown declaration is not a finding.
    #[must_use]
    pub fn is_unauthenticated(self) -> bool {
        matches!(self, Self::None)
    }

    /// Merge two declarations conservatively: the weaker assurance wins
    /// (`None` < `Unknown` < `Optional` < `Required`), so a merge can only
    /// over-report an unauthenticated surface, never hide one.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        if self.assurance() <= other.assurance() {
            self
        } else {
            other
        }
    }

    /// Assurance rank; lower is less protected.
    const fn assurance(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Unknown => 1,
            Self::Optional => 2,
            Self::Required => 3,
        }
    }
}

/// Where an entry point was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceKind {
    /// A static declaration (route table, framework manifest).
    Static,
    /// Ingested from a penthera scan report.
    Penthera,
    /// Declared by an operator.
    Manual,
}

/// One entry point: a named route with its methods, declared
/// authentication, and source.
///
/// Construction normalizes the route and the method set, so every
/// `EntryPoint` is canonical by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPoint {
    name: String,
    route: String,
    methods: Vec<Method>,
    auth: AuthKind,
    source: SourceKind,
}

impl EntryPoint {
    /// A new entry point.
    ///
    /// The route is canonicalized with [`normalize_route`]; methods are
    /// sorted and deduplicated; an empty method list means
    /// [`Method::Any`] (the entry covers every method).
    #[must_use]
    pub fn new(
        name: &str,
        route: &str,
        methods: &[Method],
        auth: AuthKind,
        source: SourceKind,
    ) -> Self {
        let mut sorted = methods.to_vec();
        sorted.sort();
        sorted.dedup();
        if sorted.is_empty() {
            sorted.push(Method::Any);
        }
        Self {
            name: String::from(name),
            route: normalize_route(route),
            methods: sorted,
            auth,
            source,
        }
    }

    /// The human label.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The normalized route.
    #[must_use]
    pub fn route(&self) -> &str {
        &self.route
    }

    /// The normalized, sorted, deduplicated method set.
    #[must_use]
    pub fn methods(&self) -> &[Method] {
        &self.methods
    }

    /// The declared authentication.
    #[must_use]
    pub fn auth(&self) -> AuthKind {
        self.auth
    }

    /// The declaring source.
    #[must_use]
    pub fn source(&self) -> SourceKind {
        self.source
    }

    /// Merge another declaration of the same route into this one:
    /// method-set union, conservative auth, strongest source, and the
    /// lexicographically smaller name (all commutative, so merge order
    /// never changes the result).
    fn merge_from(&mut self, other: Self) {
        self.methods.extend(other.methods);
        self.methods.sort();
        self.methods.dedup();
        self.auth = self.auth.merge(other.auth);
        self.source = self.source.max(other.source);
        if other.name < self.name {
            self.name = other.name;
        }
    }
}

/// An entry-point inventory: one entry per normalized route, methods
/// deduplicated within the route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    entries: Vec<EntryPoint>,
}

impl Inventory {
    /// An empty inventory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an entry point, merging it into an existing entry with the
    /// same route (route+method dedupe).
    pub fn add(&mut self, entry: EntryPoint) {
        let position = self
            .entries
            .binary_search_by(|existing| existing.route.as_str().cmp(entry.route()));
        match position {
            Ok(index) => {
                if let Some(existing) = self.entries.get_mut(index) {
                    existing.merge_from(entry);
                }
            }
            Err(index) => self.entries.insert(index, entry),
        }
    }

    /// Merge another inventory into this one (L-2: the union of entries,
    /// independent of merge order).
    pub fn merge(&mut self, other: Self) {
        for entry in other.entries {
            self.add(entry);
        }
    }

    /// Ingest every finding of a penthera report as an entry point.
    pub fn ingest(&mut self, report: &PentheraReport) {
        for entry in report.entry_points() {
            self.add(entry);
        }
    }

    /// The entries, sorted by route.
    #[must_use]
    pub fn entries(&self) -> &[EntryPoint] {
        &self.entries
    }

    /// Number of distinct routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no entry is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of distinct route+method pairs (the L-4 volume read).
    #[must_use]
    pub fn method_count(&self) -> usize {
        self.entries.iter().map(|entry| entry.methods().len()).sum()
    }
}
