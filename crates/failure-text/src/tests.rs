// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

const NEXT_STEP: &str = "Try again.";

#[test]
fn a_cause_without_a_full_stop_gets_one() {
    assert_eq!(
        join_cause_and_next_step("the host is gone", NEXT_STEP),
        "the host is gone. Try again."
    );
}

#[test]
fn a_cause_that_ends_with_a_full_stop_does_not_get_a_second_one() {
    assert_eq!(
        join_cause_and_next_step("The host is gone.", NEXT_STEP),
        "The host is gone. Try again."
    );
}

#[test]
fn a_cause_that_ends_with_an_ellipsis_keeps_it() {
    assert_eq!(
        join_cause_and_next_step("waiting...", NEXT_STEP),
        "waiting... Try again."
    );
}
