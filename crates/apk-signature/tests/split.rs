// SPDX-License-Identifier: GPL-3.0-only

//! Splitting the signer's bytes off APKs written by the testing module.

use std::io::{Cursor, Write};
use std::num::NonZeroUsize;

use apk_signature::testing::{
    LOCAL_HEADER_LEN, Payload, Scheme, Signing, SigningBlock, Storage, find_bytes,
    first_signature_file_at, noise, payload_data, samples_of, set_local_header_offset, signed_apk,
    stored_payload,
};
use apk_signature::{NotSigned, Refusal, SplitError, split_signature};
use byte_io::to_len;
use zip::write::{SimpleFileOptions, ZipWriter};

const KEY_ONE: &[u8] = b"the first test key";
const KEY_TWO: &[u8] = b"the second test key";

const STORAGES: [&[Storage]; 3] = [
    &[Storage::Stored],
    &[Storage::Deflated],
    &[Storage::Stored, Storage::Deflated],
];

const SIGNERS: [&[&str]; 2] = [&["CERT"], &["ONE", "TWO", "THREE"]];

const BLOCKS: [Option<(&[Scheme], usize)>; 6] = [
    None,
    Some((&[Scheme::V2], 4096)),
    Some((&[Scheme::V2], 65_536)),
    Some((&[Scheme::V2, Scheme::V3], 4096)),
    Some((&[Scheme::V2, Scheme::V3], 8192)),
    Some((&[Scheme::V2, Scheme::V3], 65_536)),
];

#[derive(Clone, Copy, Debug)]
struct Case {
    storages: &'static [Storage],
    signers: &'static [&'static str],
    block: Option<(&'static [Scheme], usize)>,
    descriptor: bool,
    aligned_to: Option<NonZeroUsize>,
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for storages in STORAGES {
        for signers in SIGNERS {
            for block in BLOCKS {
                for descriptor in [false, true] {
                    for aligned_to in [None, NonZeroUsize::new(4)] {
                        cases.push(Case {
                            storages,
                            signers,
                            block,
                            descriptor,
                            aligned_to,
                        });
                    }
                }
            }
        }
    }
    cases
}

fn payload_of<'a>(case: &Case, data: &'a [Vec<u8>]) -> Vec<Payload<'a>> {
    stored_payload(data)
        .into_iter()
        .enumerate()
        .map(|(index, entry)| Payload {
            storage: case.storages[index % case.storages.len()],
            descriptor: case.descriptor,
            aligned_to: case.aligned_to,
            ..entry
        })
        .collect()
}

fn signed_file(case: &Case, data: &[Vec<u8>], key: &[u8]) -> Vec<u8> {
    let signing = Signing {
        key,
        signers: Some(case.signers),
        block: case
            .block
            .map(|(schemes, len)| SigningBlock { schemes, len }),
    };
    signed_apk(&payload_of(case, data), &signing, &[])
}

fn zip_of(names: &[&str]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for name in names {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .expect("the zip starts the file");
        writer
            .write_all(b"the data of the entry")
            .expect("the file is written");
    }
    writer.finish().expect("the zip finishes").into_inner()
}

#[test]
fn the_part_starts_at_the_first_signature_file_and_ends_with_the_file() {
    let data = payload_data();
    for case in cases() {
        let signed = signed_file(&case, &data, KEY_ONE);
        let offset = first_signature_file_at(&signed, case.signers[0]);

        let part = split_signature(&signed).unwrap_or_else(|error| panic!("{case:?}: {error}"));

        assert_eq!(
            part.offset,
            u64::try_from(offset).expect("the offset fits"),
            "{case:?}"
        );
        assert_eq!(part.bytes, &signed[offset..], "{case:?}");
    }
}

#[test]
fn the_bytes_before_the_part_are_the_same_whatever_key_signs() {
    let data = payload_data();
    for case in cases() {
        let signed = signed_file(&case, &data, KEY_ONE);
        let signed_again = signed_file(&case, &data, KEY_TWO);
        let offset = first_signature_file_at(&signed, case.signers[0]);

        let part = split_signature(&signed).unwrap_or_else(|error| panic!("{case:?}: {error}"));
        let part_again =
            split_signature(&signed_again).unwrap_or_else(|error| panic!("{case:?}: {error}"));

        assert_eq!(signed[..offset], signed_again[..offset], "{case:?}");
        assert_eq!(part.offset, part_again.offset, "{case:?}");
        assert_ne!(part.bytes, part_again.bytes, "{case:?}");
    }
}

#[test]
fn the_part_holds_no_data_of_a_payload_entry() {
    let data = payload_data();
    for case in cases() {
        let signed = signed_file(&case, &data, KEY_ONE);
        let part = split_signature(&signed).unwrap_or_else(|error| panic!("{case:?}: {error}"));
        let stored_only = matches!(case.storages, [Storage::Stored]);

        for sample in data.iter().flat_map(|entry| samples_of(entry)) {
            assert_eq!(find_bytes(part.bytes, sample), None, "{case:?}");
            if stored_only {
                assert!(find_bytes(&signed, sample).is_some(), "{case:?}");
            }
        }
    }
}

#[test]
fn every_name_of_a_signature_file_starts_the_part() {
    let names = [
        "META-INF/MANIFEST.MF",
        "META-INF/CERT.SF",
        "META-INF/CERT.RSA",
        "META-INF/CERT.DSA",
        "META-INF/CERT.EC",
        "META-INF/cert.rsa",
        "META-INF/SIG-ANDROID",
        "meta-inf/manifest.mf",
        "Meta-Inf/Cert.Sf",
    ];
    for name in names {
        let signed = zip_of(&["classes.dex", name]);

        let part = split_signature(&signed).unwrap_or_else(|error| panic!("{name}: {error}"));

        assert_eq!(
            &part.bytes[LOCAL_HEADER_LEN..][..name.len()],
            name.as_bytes(),
            "{name}"
        );
    }
}

#[test]
fn a_name_of_another_kind_is_no_signature_file() {
    let names = [
        "META-INF/services/entry.SF",
        "META-INF/notes.txt",
        "assets/CERT.SF",
        "classes.dex",
    ];
    for name in names {
        let zip = zip_of(&["res/layout.xml", name]);
        let result = split_signature(&zip);

        assert!(
            matches!(result, Err(SplitError::NotSigned(NotSigned::NoSignature))),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn bytes_that_are_no_zip_are_refused() {
    let result = split_signature(b"this is not a zip archive");

    assert!(
        matches!(result, Err(SplitError::NotSigned(NotSigned::NotAZip(_)))),
        "{result:?}"
    );
}

#[test]
fn a_file_without_a_signature_file_is_refused() {
    let zip = zip_of(&["classes.dex", "resources.arsc"]);
    let result = split_signature(&zip);

    assert!(
        matches!(result, Err(SplitError::NotSigned(NotSigned::NoSignature))),
        "{result:?}"
    );
}

#[test]
fn a_file_signed_with_the_block_alone_has_its_part_after_the_last_record() {
    let data = noise(1, 500);
    let signing = Signing {
        key: KEY_ONE,
        signers: None,
        block: Some(SigningBlock {
            schemes: &[Scheme::V2, Scheme::V3],
            len: 4096,
        }),
    };

    let signed = signed_apk(&[Payload::stored("classes.dex", &data)], &signing, &[]);

    let part = split_signature(&signed).unwrap();
    let record_end = LOCAL_HEADER_LEN + "classes.dex".len() + data.len();
    assert_eq!(part.offset, to_len(record_end));
    assert_eq!(part.bytes, &signed[record_end..]);
}

#[test]
fn a_payload_entry_after_the_first_signature_file_is_refused() {
    let data = noise(1, 500);
    let signing = Signing {
        key: KEY_ONE,
        signers: Some(&["CERT"]),
        block: None,
    };

    let signed = signed_apk(
        &[Payload::stored("classes.dex", &data)],
        &signing,
        &[Payload::stored("classes2.dex", &data)],
    );

    let result = split_signature(&signed);
    let Err(SplitError::Refused(Refusal::RecordAfterSignature { name })) = result else {
        panic!("the file must give an error for its entry after the signature: {result:?}");
    };
    assert_eq!(name, "classes2.dex");
}

#[test]
fn a_directory_entry_after_the_first_signature_file_is_refused() {
    let data = noise(1, 500);
    let signing = Signing {
        key: KEY_ONE,
        signers: Some(&["CERT"]),
        block: None,
    };

    let signed = signed_apk(
        &[Payload::stored("classes.dex", &data)],
        &signing,
        &[Payload::stored("res/", &[])],
    );

    let result = split_signature(&signed);
    let Err(SplitError::Refused(Refusal::RecordAfterSignature { name })) = result else {
        panic!("the file must give an error for its entry after the signature: {result:?}");
    };
    assert_eq!(name, "res/");
}

#[test]
fn two_entries_of_one_name_are_refused() {
    let data = noise(1, 500);
    let signing = Signing {
        key: KEY_ONE,
        signers: Some(&["CERT"]),
        block: None,
    };

    let signed = signed_apk(
        &[Payload::stored("classes.dex", &data)],
        &signing,
        &[Payload::stored("classes.dex", &data)],
    );

    let result = split_signature(&signed);
    assert!(
        matches!(result, Err(SplitError::Refused(Refusal::DuplicateNames))),
        "{result:?}"
    );
}

#[test]
fn a_signature_file_that_starts_past_the_end_of_the_file_is_refused() {
    let data = noise(1, 500);
    let signing = Signing {
        key: KEY_ONE,
        signers: Some(&[]),
        block: None,
    };
    let mut signed = signed_apk(&[Payload::stored("classes.dex", &data)], &signing, &[]);
    set_local_header_offset(&mut signed, "META-INF/MANIFEST.MF", 0x7fff_fff0);

    let result = split_signature(&signed);

    let Err(SplitError::Refused(Refusal::OffsetPastEnd { offset, len })) = result else {
        panic!("the file must give an error for its offset: {result:?}");
    };
    assert_eq!(offset, 0x7fff_fff0);
    assert_eq!(len, signed.len());
}
