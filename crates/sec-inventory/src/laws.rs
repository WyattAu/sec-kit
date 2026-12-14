//! The law harnesses (ADR-0028 harness): inventory, matrix, and bridge
//! algebra as executable tests. `property-test` tier.
//!
//! indexing/unwrap are allowed in this module: the fixtures are
//! shape-checked builders and the proptest asserts are the failure signal.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::missing_panics_doc
)]

extern crate alloc;

use crate::bridge::exposure_graph;
use crate::inventory::{AuthKind, EntryPoint, Inventory, Method, SourceKind};
use crate::matrix::UnauthenticatedMatrix;
use crate::route::normalize_route;
use alloc::vec::Vec;
use proptest::prelude::*;
use sec_graph::SecError;

const ROUTES: [&str; 4] = [
    "/admin/users",
    "/api/items/:id",
    "/api/items/42/",
    "/health",
];

fn method_at(index: u8) -> Method {
    match index % 6 {
        0 => Method::Get,
        1 => Method::Post,
        2 => Method::Delete,
        3 => Method::Any,
        4 => Method::Put,
        _ => Method::Head,
    }
}

fn auth_at(index: u8) -> AuthKind {
    match index % 4 {
        0 => AuthKind::Required,
        1 => AuthKind::None,
        2 => AuthKind::Optional,
        _ => AuthKind::Unknown,
    }
}

fn source_at(index: u8) -> SourceKind {
    match index % 3 {
        0 => SourceKind::Static,
        1 => SourceKind::Penthera,
        _ => SourceKind::Manual,
    }
}

fn generated_inventory(raw: &[(u8, u8, u8, u8)]) -> Inventory {
    let mut inventory = Inventory::new();
    for &(route, method, auth, source) in raw {
        let route = ROUTES[usize::from(route) % ROUTES.len()];
        inventory.add(EntryPoint::new(
            "entry",
            route,
            &[method_at(method)],
            auth_at(auth),
            source_at(source),
        ));
    }
    inventory
}

fn raw_inventory() -> impl Strategy<Value = Vec<(u8, u8, u8, u8)>> {
    proptest::collection::vec((0u8..4u8, 0u8..6u8, 0u8..4u8, 0u8..3u8), 0..10)
}

/// L-1: an empty inventory is defined, not a panic or a division by
/// zero, and duplicate routes collapse to one entry.
pub fn empty_inventory_and_duplicate_routes() {
    let mut inventory = Inventory::new();
    assert!(inventory.is_empty());
    assert_eq!(inventory.len(), 0);
    assert_eq!(inventory.method_count(), 0);
    let matrix = UnauthenticatedMatrix::cross(&inventory, |_| true);
    assert!(matrix.is_empty());
    assert_eq!(matrix.len(), 0);
    assert_eq!(matrix.findings(), 0);
    assert_eq!(matrix.methods_examined(), 0);
    assert_eq!(matrix.finding_fraction(), None);
    assert_eq!(exposure_graph(&inventory), Err(SecError::Empty));

    inventory.add(EntryPoint::new(
        "a",
        "/admin/",
        &[Method::Get],
        AuthKind::None,
        SourceKind::Static,
    ));
    inventory.add(EntryPoint::new(
        "b",
        "/admin",
        &[Method::Get],
        AuthKind::Required,
        SourceKind::Manual,
    ));
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory.method_count(), 1);
    assert_eq!(
        inventory.entries().first().map(EntryPoint::auth),
        Some(AuthKind::None),
        "the weaker auth declaration wins a merge"
    );
}

/// Normalization is canonical and idempotent over arbitrary text.
pub fn normalize_route_is_idempotent() {
    proptest!(|(route in "[ -~]{0,24}")| {
        let once = normalize_route(&route);
        let twice = normalize_route(&once);
        prop_assert_eq!(&once, &twice);
        prop_assert!(once.starts_with('/'));
        prop_assert!(!once.contains('?'));
        if once.len() > 1 {
            prop_assert!(!once.ends_with('/'));
        }
    });
}

/// L-2: merge is the union of entries, commutative and idempotent.
pub fn merge_is_union() {
    proptest!(|(raw_a in raw_inventory(), raw_b in raw_inventory())| {
        let a = generated_inventory(&raw_a);
        let b = generated_inventory(&raw_b);
        let mut forward = a.clone();
        forward.merge(b.clone());
        let mut backward = b.clone();
        backward.merge(a.clone());
        prop_assert_eq!(&forward, &backward);
        for entry in a.entries().iter().chain(b.entries().iter()) {
            let merged = forward.entries().iter().find(|candidate| candidate.route() == entry.route());
            prop_assert!(merged.is_some(), "route {} missing after merge", entry.route());
            if let Some(merged) = merged {
                for method in entry.methods() {
                    prop_assert!(merged.methods().contains(method));
                }
            }
        }
        let mut twice = forward.clone();
        twice.merge(forward.clone());
        prop_assert_eq!(twice, forward);
    });
}

/// L-4: every matrix read equals the rows it was computed from.
pub fn matrix_counts_match_rows() {
    proptest!(|(raw in raw_inventory())| {
        let inventory = generated_inventory(&raw);
        let matrix = UnauthenticatedMatrix::cross(&inventory, |entry| entry.route().starts_with("/api"));
        prop_assert_eq!(matrix.len(), inventory.len());
        prop_assert_eq!(matrix.methods_examined(), inventory.method_count());
        let findings: usize = matrix.rows().iter().map(|row| row.findings().len()).sum();
        prop_assert_eq!(matrix.findings(), findings);
        let facing = matrix.rows().iter().filter(|row| row.internet_facing()).count();
        prop_assert_eq!(matrix.internet_facing(), facing);
        let flagged = matrix.rows().iter().filter(|row| row.flagged()).count();
        prop_assert_eq!(matrix.flagged_entries(), flagged);
        prop_assert_eq!(
            matrix.finding_fraction().is_some(),
            matrix.methods_examined() > 0
        );
    });
}

/// Matrix law: an entry declaring `Required` auth is never flagged.
pub fn required_auth_is_never_flagged() {
    proptest!(|(raw in raw_inventory())| {
        let inventory = generated_inventory(&raw);
        let matrix = UnauthenticatedMatrix::cross(&inventory, |_| true);
        for row in matrix.rows() {
            if row.entry().auth() == AuthKind::Required {
                prop_assert!(row.findings().is_empty());
                prop_assert!(!row.flagged());
            }
        }
        let required = EntryPoint::new(
            "required",
            "/admin",
            &[Method::Get, Method::Post],
            AuthKind::Required,
            SourceKind::Static,
        );
        let mut only = Inventory::new();
        only.add(required);
        let matrix = UnauthenticatedMatrix::cross(&only, |_| true);
        prop_assert_eq!(matrix.findings(), 0);
        prop_assert_eq!(matrix.methods_examined(), 2);
        prop_assert_eq!(matrix.internet_facing(), 1);
    });
}

/// Matrix law: a row is flagged exactly when it is internet-facing and
/// unauthenticated.
pub fn flag_iff_facing_and_unauthenticated() {
    proptest!(|(raw in raw_inventory())| {
        let inventory = generated_inventory(&raw);
        let matrix = UnauthenticatedMatrix::cross(&inventory, |entry| entry.route().len() % 2 == 0);
        for row in matrix.rows() {
            let expected = row.internet_facing() && row.entry().auth() == AuthKind::None;
            prop_assert_eq!(row.flagged(), expected);
            for finding in row.findings() {
                prop_assert_eq!(finding.route(), row.entry().route());
                prop_assert!(row.entry().methods().contains(finding.method()));
            }
        }
    });
}

/// L-4 for the bridge: the graph carries every entry and surface, and
/// each blast-radius read carries the graph's node count.
pub fn bridge_blast_radius_carries_total() {
    proptest!(|(raw in raw_inventory())| {
        let inventory = generated_inventory(&raw);
        if inventory.is_empty() {
            prop_assert_eq!(exposure_graph(&inventory), Err(SecError::Empty));
        } else {
            let bridged = exposure_graph(&inventory).expect("a non-empty inventory graphs");
            let graph = bridged.graph();
            prop_assert_eq!(
                graph.node_count(),
                bridged.service_nodes().len() + bridged.entry_nodes().len()
            );
            for service in bridged.service_nodes() {
                let radius = bridged.blast_radius(service);
                prop_assert_eq!(radius.total(), graph.node_count());
            }
            for entry in inventory.entries() {
                prop_assert!(bridged.entry_node(entry.route()).is_some());
            }
        }
    });
}
