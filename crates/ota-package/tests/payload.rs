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
    snapshot_compression, write_on_threads, write_payload_on_threads,
};
use release::{
    BuildFacts, BuildTime, ChunkOperation, ChunkOperationKind, CowEstimate, OtaCertificate,
    Package, PackageFacts, PackageSignatures, PartitionName, PropertyValue, Signature,
    SnapshotCompression, SnapshotCompressionFeatures, SuperGroup, SuperGroupName, SuperPartition,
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

fn dynamic_package(compression: Option<SnapshotCompression>, image_bytes: &[u8]) -> Package {
    let system = PartitionName::from_str("system").unwrap();
    let operation = ChunkOperation {
        kind: ChunkOperationKind::Replace,
        size: to_len(image_bytes.len()),
        sha256: Sha256Digest::of(image_bytes),
    };
    let mut package = package();
    package.facts.super_partition = Some(SuperPartition {
        groups: vec![SuperGroup {
            name: SuperGroupName::from_str("qti_dynamic_partitions").unwrap(),
            size: 1024 * 1024,
            partitions: vec![system.clone()],
        }],
        snapshots: true,
        compression,
    });
    package.partitions = BTreeMap::from([(system, vec![operation])]);
    package
}

fn write_single_partition(mut package: Package, image_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let system = PartitionName::from_str("system").unwrap();
    let make_sources = || {
        vec![PayloadImageSource {
            image: PayloadImage {
                partition: system.clone(),
                size: to_len(image_bytes.len()),
                sha256: Sha256Digest::of(image_bytes),
            },
            source: Rc::new(MemorySource::new(image_bytes.to_vec())),
        }]
    };
    let mut payload_bytes = Vec::new();
    let _framing = write_payload_on_threads(
        &package.facts,
        &package.partitions,
        &package.signatures.metadata,
        &package.signatures.payload,
        make_sources(),
        |bytes| payload_bytes.extend_from_slice(bytes),
    )
    .unwrap();
    package.payload_crc32 = crc32fast::hash(&payload_bytes);
    let mut zip_bytes = Vec::new();
    write_on_threads(&package, make_sources(), |bytes| {
        zip_bytes.extend_from_slice(bytes);
    })
    .unwrap();
    (zip_bytes, payload_bytes)
}

#[test]
fn non_vabc_dynamic_package_writes_no_vabc_fields() {
    let image_bytes = vec![0x5a; 4096];
    let package = dynamic_package(None, &image_bytes);
    let (zip_bytes, payload_bytes) = write_single_partition(package, &image_bytes);

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let mut zip_payload = Vec::new();
    let _len = archive
        .by_name(PAYLOAD_ENTRY)
        .unwrap()
        .read_to_end(&mut zip_payload)
        .unwrap();
    assert_eq!(zip_payload, payload_bytes);

    let signed = SignedPayload::read(&MemorySource::new(payload_bytes)).unwrap();
    let dynamic = signed.manifest.dynamic_partition_metadata.as_ref().unwrap();
    assert_eq!(dynamic.snapshot_enabled, Some(true));
    assert_eq!(dynamic.vabc_enabled, None);
    assert_eq!(dynamic.vabc_compression_param, None);
    assert_eq!(dynamic.cow_version, None);
    assert_eq!(dynamic.vabc_feature_set, None);
    assert_eq!(dynamic.compression_factor, None);
    assert_eq!(dynamic.disable_ublk, None);
    assert_eq!(signed.manifest.partitions[0].estimate_cow_size, None);
    assert_eq!(signed.manifest.partitions[0].estimate_op_count_max, None);
    assert_eq!(snapshot_compression(&signed.manifest).unwrap(), None);
}

#[test]
fn vabc_dynamic_package_roundtrips_compressed_and_uncompressed_payloads() {
    let image_bytes = vec![0x3c; 4096];
    let system = PartitionName::from_str("system").unwrap();
    let compression = SnapshotCompression {
        enabled: Some(true),
        compression_param: Some("gz".to_owned()),
        cow_version: Some(3),
        feature_set: Some(SnapshotCompressionFeatures {
            threaded: Some(true),
            batch_writes: Some(false),
        }),
        compression_factor: Some(4096),
        disable_ublk: Some(true),
        partitions: BTreeMap::from([(
            system,
            CowEstimate {
                cow_size: Some(529_040_532),
                op_count_max: Some(128),
            },
        )]),
    };
    let package = dynamic_package(Some(compression.clone()), &image_bytes);
    let (zip_bytes, payload_bytes) = write_single_partition(package, &image_bytes);

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let mut zip_payload = Vec::new();
    let _len = archive
        .by_name(PAYLOAD_ENTRY)
        .unwrap()
        .read_to_end(&mut zip_payload)
        .unwrap();
    assert_eq!(zip_payload, payload_bytes);

    let signed = SignedPayload::read(&MemorySource::new(payload_bytes)).unwrap();
    assert_eq!(
        snapshot_compression(&signed.manifest).unwrap(),
        Some(compression)
    );
}

#[test]
fn explicitly_disabled_vabc_roundtrips_verbatim() {
    let image_bytes = vec![0x11; 4096];
    let compression = SnapshotCompression {
        enabled: Some(false),
        compression_param: Some(String::new()),
        ..SnapshotCompression::default()
    };
    let package = dynamic_package(Some(compression.clone()), &image_bytes);
    let (_zip_bytes, payload_bytes) = write_single_partition(package, &image_bytes);

    let signed = SignedPayload::read(&MemorySource::new(payload_bytes)).unwrap();
    assert_eq!(
        snapshot_compression(&signed.manifest).unwrap(),
        Some(compression)
    );
}
