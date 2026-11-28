// SPDX-License-Identifier: GPL-3.0-only

//! The singular and plural that `counted` writes.

use counted::counted;

#[test]
fn one_takes_the_singular() {
    assert_eq!(counted(1_u32, "place", "places"), "1 place");
}

#[test]
fn zero_and_every_number_above_one_take_the_plural() {
    assert_eq!(counted(0_usize, "path", "paths"), "0 paths");
    assert_eq!(counted(2_u64, "path", "paths"), "2 paths");
    assert_eq!(counted(1_000_u32, "minute", "minutes"), "1000 minutes");
}
