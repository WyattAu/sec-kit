//! Ingestion of penthera scan reports.
//!
//! The published penthera report is documented by the skill's
//! `validate-report.mjs` and `references/reporting.md`: a JSON object
//! with a `timestamp` string and a `findings` array of
//! `{severity, title, description, url, category, source, wstg}`. The
//! documented finding shape carries no `method` or `auth_state`, so
//! ingestion defaults them to [`Method::Any`] and [`AuthKind::Unknown`].
//! Optional extension fields `method`, `auth_state`, and `evidence` are
//! honoured when a producer supplies them.

use crate::inventory::{AuthKind, EntryPoint, Method, SourceKind};
use crate::matrix::Severity;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde_json::Value;

/// One finding ingested from a penthera report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PentheraFinding {
    url: String,
    method: Method,
    auth_state: AuthKind,
    severity: Severity,
    evidence: String,
}

impl PentheraFinding {
    /// The finding URL, as reported.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The reported method, or [`Method::Any`] when the report has none.
    #[must_use]
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The reported auth state, or [`AuthKind::Unknown`] when absent.
    #[must_use]
    pub fn auth_state(&self) -> AuthKind {
        self.auth_state
    }

    /// The reported severity.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The evidence text (explicit `evidence`, else title and
    /// description).
    #[must_use]
    pub fn evidence(&self) -> &str {
        &self.evidence
    }

    /// The entry point this finding declares.
    #[must_use]
    pub fn entry_point(&self) -> EntryPoint {
        EntryPoint::new(
            &self.url,
            &self.url,
            core::slice::from_ref(&self.method),
            self.auth_state,
            SourceKind::Penthera,
        )
    }
}

/// A parsed penthera report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PentheraReport {
    findings: Vec<PentheraFinding>,
}

impl PentheraReport {
    /// Parse a penthera report from JSON.
    ///
    /// # Errors
    /// [`ParseError`] names the first malformed field: invalid JSON, a
    /// non-object document, a missing or non-array `findings`, a
    /// non-object finding, a missing `url`, a non-string `method`, or an
    /// unrecognized `severity`.
    pub fn parse(json: &str) -> Result<Self, ParseError> {
        let value: Value =
            serde_json::from_str(json).map_err(|error| ParseError::Json(error.to_string()))?;
        let object = value.as_object().ok_or(ParseError::NotAnObject)?;
        let findings = object.get("findings").ok_or(ParseError::MissingFindings)?;
        let array = findings.as_array().ok_or(ParseError::FindingsNotArray)?;
        let mut parsed = Vec::with_capacity(array.len());
        for (index, item) in array.iter().enumerate() {
            let finding = item
                .as_object()
                .ok_or(ParseError::FindingNotObject { index })?;
            let url = finding
                .get("url")
                .and_then(Value::as_str)
                .filter(|url| !url.is_empty())
                .ok_or(ParseError::MissingUrl { index })?;
            let method = match finding.get("method") {
                None | Some(Value::Null) => Method::Any,
                Some(Value::String(token)) => Method::from_token(token),
                Some(_) => return Err(ParseError::InvalidMethod { index }),
            };
            let auth_state = match finding.get("auth_state") {
                Some(Value::String(token)) => AuthKind::from_token(token),
                _ => AuthKind::Unknown,
            };
            let severity = match finding.get("severity") {
                None | Some(Value::Null) => Severity::Info,
                Some(Value::String(token)) => {
                    Severity::from_token(token).ok_or(ParseError::InvalidSeverity { index })?
                }
                Some(_) => return Err(ParseError::InvalidSeverity { index }),
            };
            let evidence = finding
                .get("evidence")
                .and_then(Value::as_str)
                .map_or_else(|| evidence_from(finding), ToString::to_string);
            parsed.push(PentheraFinding {
                url: String::from(url),
                method,
                auth_state,
                severity,
                evidence,
            });
        }
        Ok(Self { findings: parsed })
    }

    /// The parsed findings.
    #[must_use]
    pub fn findings(&self) -> &[PentheraFinding] {
        &self.findings
    }

    /// Number of findings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.findings.len()
    }

    /// True when the report has no findings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// The entry points declared by the findings.
    #[must_use]
    pub fn entry_points(&self) -> Vec<EntryPoint> {
        self.findings
            .iter()
            .map(PentheraFinding::entry_point)
            .collect()
    }
}

/// Why a penthera report could not be ingested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The document is not valid JSON (detail from the parser).
    Json(String),
    /// The top-level value is not an object.
    NotAnObject,
    /// The document has no `findings` field.
    MissingFindings,
    /// `findings` is not an array.
    FindingsNotArray,
    /// A finding is not an object.
    FindingNotObject {
        /// Position of the finding in `findings`.
        index: usize,
    },
    /// A finding has no non-empty string `url`.
    MissingUrl {
        /// Position of the finding in `findings`.
        index: usize,
    },
    /// A finding's `method` is present but not a string.
    InvalidMethod {
        /// Position of the finding in `findings`.
        index: usize,
    },
    /// A finding's `severity` is not one of
    /// `critical|high|medium|low|info`.
    InvalidSeverity {
        /// Position of the finding in `findings`.
        index: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(detail) => write!(f, "invalid JSON: {detail}"),
            Self::NotAnObject => f.write_str("report is not a JSON object"),
            Self::MissingFindings => f.write_str("report has no `findings` field"),
            Self::FindingsNotArray => f.write_str("`findings` is not an array"),
            Self::FindingNotObject { index } => {
                write!(f, "finding {index} is not an object")
            }
            Self::MissingUrl { index } => {
                write!(f, "finding {index} has no non-empty string `url`")
            }
            Self::InvalidMethod { index } => {
                write!(f, "finding {index} has a non-string `method`")
            }
            Self::InvalidSeverity { index } => {
                write!(f, "finding {index} has an unrecognized `severity`")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// Evidence from the documented fields: title and description.
fn evidence_from(finding: &serde_json::Map<String, Value>) -> String {
    let title = finding.get("title").and_then(Value::as_str).unwrap_or("");
    let description = finding
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    match (title.is_empty(), description.is_empty()) {
        (true, true) => String::new(),
        (false, true) => String::from(title),
        (true, false) => String::from(description),
        (false, false) => alloc::format!("{title}: {description}"),
    }
}
