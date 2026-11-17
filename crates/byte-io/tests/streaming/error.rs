// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::io;

use byte_io::{Digest, SourceError, TransferFault};

#[test]
fn a_digest_is_written_as_lowercase_hexadecimal() {
    assert_eq!(Digest::new(vec![0x00, 0xab, 0x0f]).to_string(), "00ab0f");
}

#[test]
fn an_integrity_failure_shows_its_range_and_both_digests() {
    let error = SourceError::Integrity {
        range: 10..20,
        expected: Digest::new(vec![0xaa, 0xbb]),
        found: Digest::new(vec![0xcc, 0xdd]),
    };
    let message = error.to_string();
    assert!(message.contains("10..20"), "{message}");
    assert!(message.contains("aabb"), "{message}");
    assert!(message.contains("ccdd"), "{message}");
}

#[test]
fn a_decode_failure_shows_its_range_and_keeps_the_cause_of_the_decoder() {
    let cause = io::Error::new(io::ErrorKind::InvalidData, "bad stream");
    let error = SourceError::Decode {
        range: 4..9,
        source: cause,
    };
    let message = error.to_string();
    assert!(message.contains("4..9"), "{message}");
    assert!(message.contains("bad stream"), "{message}");
    let source = error.source().expect("the decoder failure is the source");
    assert_eq!(source.to_string(), "bad stream");
}

#[test]
fn a_failure_of_the_store_of_a_copy_keeps_the_cause_of_the_storage() {
    let cause = io::Error::new(io::ErrorKind::TimedOut, "the disk timed out");
    let error = SourceError::Store(cause);
    let message = error.to_string();
    assert!(message.contains("the disk timed out"), "{message}");
    let source = error.source().expect("the storage failure is the source");
    assert_eq!(source.to_string(), "the disk timed out");
}

#[test]
fn a_failure_of_the_host_shows_the_name_and_the_message_the_host_gave() {
    let error = SourceError::Host {
        name: "NotReadableError".to_owned(),
        message: "the file changed".to_owned(),
    };
    let message = error.to_string();
    assert!(message.contains("NotReadableError"), "{message}");
    assert!(message.contains("the file changed"), "{message}");
}

#[test]
fn an_io_failure_comes_back_from_the_io_error_with_its_kind() {
    let error = io::Error::from(SourceError::Io(io::ErrorKind::NotFound.into()));
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn an_invalid_structure_is_invalid_data_and_shows_the_reason_it_was_given() {
    let error = SourceError::structure("unknown chunk type");

    let SourceError::Structure { source } = &error else {
        panic!("the error must be an invalid structure: {error:?}");
    };
    assert_eq!(source.kind(), io::ErrorKind::InvalidData);
    let message = error.to_string();
    assert!(message.contains("unknown chunk type"), "{message}");
}

#[test]
fn an_unsupported_layout_names_its_format_and_shows_the_reason_it_was_given() {
    let error = SourceError::unsupported("some-format", "compression with an unread codec");

    let SourceError::Unsupported { format, source } = &error else {
        panic!("the error must be an unsupported layout: {error:?}");
    };
    assert_eq!(format, "some-format");
    assert_eq!(source.kind(), io::ErrorKind::Unsupported);
    let message = error.to_string();
    assert!(message.contains("some-format"), "{message}");
    assert!(
        message.contains("compression with an unread codec"),
        "{message}"
    );
}

#[test]
fn every_other_case_rides_inside_the_io_error() {
    let error = io::Error::from(SourceError::BodyExceedsLength { declared: 3 });
    assert_eq!(error.kind(), io::ErrorKind::Other);
    let inner = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<SourceError>());
    assert!(matches!(
        inner,
        Some(SourceError::BodyExceedsLength { declared: 3 })
    ));
}

#[test]
fn a_failed_transfer_keeps_the_failure_of_the_module_that_made_it_as_its_source() {
    let cause = io::Error::other("the host closed the connection");
    let error = SourceError::Transfer {
        fault: TransferFault::Unavailable,
        source: cause,
    };

    let message = error.to_string();

    assert!(
        message.contains("the host closed the connection"),
        "{message}"
    );
    let source = error.source().expect("the transfer failure is the source");
    assert_eq!(source.to_string(), "the host closed the connection");
}
