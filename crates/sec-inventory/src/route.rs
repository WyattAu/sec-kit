//! Route normalization: one canonical identity per route surface.

use alloc::string::String;
use alloc::vec::Vec;

/// Normalize a route to its canonical inventory identity.
///
/// The rules are deterministic and idempotent:
///
/// - surrounding whitespace is trimmed; a query string and fragment are
///   dropped;
/// - an absolute URL (`scheme://authority/...`) reduces to its path;
/// - the result is lowercase;
/// - duplicate slashes collapse and a leading slash is always present;
/// - a trailing slash is removed, except for the root `/`;
/// - path parameters canonicalize to `{param}`: `:id`, `{id}`, `<id>`,
///   all-digit segments, and UUID-shaped segments.
///
/// # Examples
///
/// ```
/// use sec_inventory::normalize_route;
///
/// assert_eq!(normalize_route("/Users/42/"), "/users/{param}");
/// assert_eq!(normalize_route("https://api.example.com/Admin?x=1"), "/admin");
/// assert_eq!(normalize_route("//"), "/");
/// ```
#[must_use]
pub fn normalize_route(route: &str) -> String {
    let trimmed = route.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or("");
    let path = match without_query.find("://") {
        Some(scheme_end) => {
            let after_scheme = without_query.get(scheme_end + 3..).unwrap_or("");
            match after_scheme.find('/') {
                Some(slash) => after_scheme.get(slash..).unwrap_or("/"),
                None => "/",
            }
        }
        None => without_query,
    };
    let lowered = path.to_ascii_lowercase();
    let segments: Vec<&str> = lowered
        .split('/')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let mut canonical = String::from("/");
    for (index, segment) in segments.into_iter().enumerate() {
        if index > 0 {
            canonical.push('/');
        }
        if is_parameter(segment) {
            canonical.push_str("{param}");
        } else {
            canonical.push_str(segment);
        }
    }
    canonical
}

/// Whether a segment is a path parameter rather than a literal.
fn is_parameter(segment: &str) -> bool {
    if segment.len() > 1 && segment.starts_with(':') {
        return true;
    }
    if segment.len() > 2 && segment.starts_with('{') && segment.ends_with('}') {
        return true;
    }
    if segment.len() > 2 && segment.starts_with('<') && segment.ends_with('>') {
        return true;
    }
    if !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    is_uuid(segment)
}

/// A canonical 8-4-4-4-12 hexadecimal UUID.
fn is_uuid(segment: &str) -> bool {
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    if segment.len() != 36 {
        return false;
    }
    segment.bytes().enumerate().all(|(index, byte)| {
        if DASHES.contains(&index) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}
