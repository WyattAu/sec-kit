//! The law harness as tests (MS-8): one test per law function. An
//! instance whose harness is not called is an instance that does not exist.

use sec_reach::laws;

#[test]
fn empty_inputs_are_defined() {
    laws::empty_inputs_are_defined();
}

#[test]
fn record_merge_is_a_lattice() {
    laws::record_merge_is_a_lattice();
}

#[test]
fn records_carry_node_counts() {
    laws::records_carry_node_counts();
}

#[test]
fn unrelated_feature_toggle_is_isolated() {
    laws::unrelated_feature_toggle_is_isolated();
}

#[test]
fn verdict_ladder_is_total() {
    laws::verdict_ladder_is_total();
}
