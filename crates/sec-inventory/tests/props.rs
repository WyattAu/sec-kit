//! The law harness as tests (MS-8): one test per law function. An
//! instance whose harness is not called is an instance that does not exist.

use sec_inventory::laws;

#[test]
fn empty_inventory_and_duplicate_routes() {
    laws::empty_inventory_and_duplicate_routes();
}

#[test]
fn normalize_route_is_idempotent() {
    laws::normalize_route_is_idempotent();
}

#[test]
fn merge_is_union() {
    laws::merge_is_union();
}

#[test]
fn matrix_counts_match_rows() {
    laws::matrix_counts_match_rows();
}

#[test]
fn required_auth_is_never_flagged() {
    laws::required_auth_is_never_flagged();
}

#[test]
fn flag_iff_facing_and_unauthenticated() {
    laws::flag_iff_facing_and_unauthenticated();
}

#[test]
fn bridge_blast_radius_carries_total() {
    laws::bridge_blast_radius_carries_total();
}
