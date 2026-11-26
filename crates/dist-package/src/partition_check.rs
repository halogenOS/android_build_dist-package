// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::fmt;

use ota_package::PayloadImageSource;
use release::{ChunkOperation, PartitionName};
use sha256::Sha256Digest;

pub(crate) struct SignedPartition {
    image: PayloadPartition,
    operations: Vec<ChunkOperation>,
}

impl SignedPartition {
    pub(crate) fn new(image: PayloadPartition, operations: Vec<ChunkOperation>) -> Self {
        Self { image, operations }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PayloadPartition {
    name: String,
    size: Option<u64>,
    sha256: Option<Sha256Digest>,
}

impl PayloadPartition {
    pub(crate) fn new(name: String, size: Option<u64>, sha256: Option<Sha256Digest>) -> Self {
        Self { name, size, sha256 }
    }
}

impl fmt::Display for PayloadPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.name;
        match (self.size, self.sha256) {
            (Some(size), Some(sha256)) => {
                write!(f, "{name} of {size} bytes with the SHA-256 {sha256}")
            }
            (Some(size), None) => write!(f, "{name} of {size} bytes without a SHA-256"),
            (None, Some(sha256)) => write!(f, "{name} without a length, with the SHA-256 {sha256}"),
            (None, None) => write!(f, "{name} without a length and a SHA-256"),
        }
    }
}

/// The chunk operations of `signed` by partition, when the payload writes one partition for each
/// image in `images`, in the same order and with the same size and SHA-256.
pub(crate) fn check_partitions(
    signed: Vec<SignedPartition>,
    images: &[PayloadImageSource],
) -> Result<BTreeMap<PartitionName, Vec<ChunkOperation>>, Box<PartitionsDifference>> {
    let given: Vec<PayloadPartition> = images
        .iter()
        .map(|listed| PayloadPartition {
            name: listed.image.partition.as_str().to_owned(),
            size: Some(listed.image.size),
            sha256: Some(listed.image.sha256),
        })
        .collect();
    let given_names: Vec<String> = given
        .iter()
        .map(|partition| partition.name.clone())
        .collect();
    let signed_names: Vec<String> = signed
        .iter()
        .map(|partition| partition.image.name.clone())
        .collect();
    if given_names != signed_names {
        return Err(Box::new(PartitionsDifference::Names {
            given: given_names,
            signed: signed_names,
        }));
    }
    if let Some((given, signed)) = given
        .into_iter()
        .zip(&signed)
        .find(|(given, signed)| *given != signed.image)
    {
        return Err(Box::new(PartitionsDifference::Partition {
            given,
            signed: signed.image.clone(),
        }));
    }
    Ok(images
        .iter()
        .map(|listed| listed.image.partition.clone())
        .zip(signed.into_iter().map(|partition| partition.operations))
        .collect())
}

#[derive(Debug)]
pub(crate) enum PartitionsDifference {
    Names {
        given: Vec<String>,
        signed: Vec<String>,
    },
    Partition {
        given: PayloadPartition,
        signed: PayloadPartition,
    },
}

impl fmt::Display for PartitionsDifference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Names { given, signed } => write!(
                f,
                "the release images give the partitions {}, and the signed payload writes {}",
                given.join(", "),
                signed.join(", ")
            ),
            Self::Partition { given, signed } => write!(
                f,
                "the release images give {given}, and the signed payload writes {signed}"
            ),
        }
    }
}
