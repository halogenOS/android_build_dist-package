// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Writing an OTA package from payload images and reading its payload back.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::rc::Rc;
use std::str::FromStr;

use byte_io::{MemorySource, to_len};
use ota_package::{
    PAYLOAD_ENTRY, PackageError, PayloadImage, PayloadImageSource, SignedPayload, chunk_operations,
    write_on_threads,
};
use release::{
    BuildFacts, BuildTime, ChunkOperationKind, OtaCertificate, Package, PackageFacts,
    PackageSignatures, PartitionName, PropertyValue, Signature,
};
use sha256::Sha256Digest;
use zip::ZipArchive;

const PAYLOAD: &[u8] = include_bytes!("fixtures/payload.bin");
const CHUNK_LEN: usize = 2 * 1024 * 1024;

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33).to_le_bytes()[0]
        })
        .collect()
}

fn image() -> Vec<u8> {
    [
        noise(512, 1).repeat(CHUNK_LEN / 512),
        vec![0; CHUNK_LEN],
        noise(4096, 2),
    ]
    .concat()
}

fn property(value: &str) -> PropertyValue {
    PropertyValue::from_str(value).unwrap()
}

fn package() -> Package {
    let signed = SignedPayload::read(&MemorySource::new(PAYLOAD.to_vec())).unwrap();
    let operations = chunk_operations(&signed.manifest.partitions[0]).unwrap();
    Package {
        facts: PackageFacts {
            build: BuildFacts {
                device: property("device"),
                fingerprint: property("fingerprint"),
                incremental: property("1"),
                sdk_level: 37,
                security_patch_level: property("2026-11-05"),
                timestamp: BuildTime::try_from(1_763_300_000).unwrap(),
            },
            super_partition: None,
            ota_certificate: OtaCertificate::from_str(
                "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            )
            .unwrap(),
            apex_info: None,
            care_map: None,
            avb_public_key: None,
            partition_builds: BTreeMap::new(),
            postinstall: BTreeMap::new(),
        },
        partitions: BTreeMap::from([(PartitionName::from_str("system").unwrap(), operations)]),
        payload_crc32: crc32fast::hash(PAYLOAD),
        signatures: PackageSignatures {
            metadata: signed.metadata_signature,
            payload: signed.payload_signature,
            whole_file: Signature::new(vec![1; 16]).unwrap(),
        },
        sha256: Sha256Digest::of(&[]),
        size: 0,
        uncompressed_payload: None,
    }
}

fn write(package: &Package) -> Result<Vec<u8>, PackageError> {
    let image = image();
    let listed = PayloadImage {
        partition: PartitionName::from_str("system").unwrap(),
        size: to_len(image.len()),
        sha256: Sha256Digest::of(&image),
    };
    let images = vec![PayloadImageSource {
        image: listed,
        source: Rc::new(MemorySource::new(image)),
    }];
    let mut written = Vec::new();
    write_on_threads(package, images, |bytes| {
        written.extend_from_slice(bytes);
    })?;
    Ok(written)
}

#[test]
fn writes_the_payload_of_the_build() {
    let package = package();
    let kinds: Vec<ChunkOperationKind> = package
        .partitions
        .values()
        .flatten()
        .map(|operation| operation.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            ChunkOperationKind::ReplaceXz,
            ChunkOperationKind::ReplaceBz,
            ChunkOperationKind::Replace
        ]
    );
    let mut archive = ZipArchive::new(Cursor::new(write(&package).unwrap())).unwrap();
    let mut payload = Vec::new();
    let _len = archive
        .by_name(PAYLOAD_ENTRY)
        .unwrap()
        .read_to_end(&mut payload)
        .unwrap();
    assert!(
        payload == PAYLOAD,
        "the payload differs from the payload of the build"
    );
}

#[test]
fn refuses_data_that_the_release_does_not_list() {
    let mut package = package();
    let partition = package.partitions.values_mut().next().unwrap();
    partition[1].sha256 = Sha256Digest::of(b"other data");
    assert!(matches!(
        write(&package),
        Err(PackageError::OperationData(difference)) if difference.index == 1
    ));
}
