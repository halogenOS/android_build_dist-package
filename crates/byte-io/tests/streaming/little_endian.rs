// SPDX-License-Identifier: GPL-3.0-or-later

use byte_io::{u16_le, u32_le};

#[test]
fn a_number_is_read_with_its_low_byte_first() {
    let bytes = [0x01, 0x02, 0x03, 0x04, 0x05];

    assert_eq!(u16_le(&bytes, 1), Some(0x0302));
    assert_eq!(u32_le(&bytes, 1), Some(0x0504_0302));
}

#[test]
fn a_number_that_ends_exactly_at_the_end_of_the_slice_is_read() {
    let bytes = [0x01, 0x02, 0x03, 0x04];

    assert_eq!(u16_le(&bytes, 2), Some(0x0403));
    assert_eq!(u32_le(&bytes, 0), Some(0x0403_0201));
}

#[test]
fn a_number_that_ends_behind_the_slice_is_none() {
    let bytes = [0x01, 0x02, 0x03, 0x04];

    assert_eq!(u16_le(&bytes, 3), None);
    assert_eq!(u32_le(&bytes, 1), None);
}

#[test]
fn a_position_behind_the_slice_is_none() {
    let bytes = [0x01, 0x02];

    assert_eq!(u16_le(&bytes, 3), None);
    assert_eq!(u32_le(&bytes, usize::MAX), None);
}
