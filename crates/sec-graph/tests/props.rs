//! The law harness as tests (MS-8): one test per law function. An
//! instance whose harness is not called is an instance that does not exist.

use sec_graph::laws;

#[test]
fn empty_graph_reads_are_defined() {
    laws::empty_graph_reads_are_defined();
}

#[test]
fn blast_radius_is_reverse_reachability() {
    laws::blast_radius_is_reverse_reachability();
}

#[test]
fn blast_radius_matches_warshall_oracle() {
    laws::blast_radius_matches_warshall_oracle();
}

#[test]
fn min_attack_path_matches_bellman_ford() {
    laws::min_attack_path_matches_bellman_ford();
}

#[test]
fn min_attack_path_scales_with_weights() {
    laws::min_attack_path_scales_with_weights();
}

#[test]
fn k_core_matches_bruteforce() {
    laws::k_core_matches_bruteforce();
}

#[test]
fn k_core_cascade_matches_naive() {
    laws::k_core_cascade_matches_naive();
}

#[test]
fn cascade_threshold_matches_enumeration() {
    laws::cascade_threshold_matches_enumeration();
}

#[test]
fn merged_disjoint_is_union() {
    laws::merged_disjoint_is_union();
}

#[test]
fn edge_order_is_invariant() {
    laws::edge_order_is_invariant();
}

#[test]
fn escalation_surface_matches_filtered_reach() {
    laws::escalation_surface_matches_filtered_reach();
}

#[test]
fn interdependent_cascade_matches_oracle() {
    laws::interdependent_cascade_matches_oracle();
}
