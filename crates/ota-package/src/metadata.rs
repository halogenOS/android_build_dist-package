// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use prost::Message;
use release::{
    BuildFacts, BuildTime, BuildTimeError, InvalidText, PackageFacts, PartitionBuild,
    PartitionName, PropertyValue,
};

use crate::PackageError;

const AB_PROPERTY_FILES: &str = "ota-property-files";
const STREAMING_PROPERTY_FILES: &str = "ota-streaming-property-files";
const PAYLOAD_METADATA: &str = "payload_metadata.bin";
const REQUIRED_CACHE: &str = "0";

mod proto {
    use std::collections::BTreeMap;

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(super) struct OtaMetadata {
        #[prost(enumeration = "OtaType", tag = "1")]
        pub r#type: i32,
        #[prost(btree_map = "string, string", tag = "4")]
        pub property_files: BTreeMap<String, String>,
        #[prost(message, optional, tag = "5")]
        pub precondition: Option<DeviceState>,
        #[prost(message, optional, tag = "6")]
        pub postcondition: Option<DeviceState>,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(super) struct DeviceState {
        #[prost(string, repeated, tag = "1")]
        pub device: Vec<String>,
        #[prost(string, repeated, tag = "2")]
        pub build: Vec<String>,
        #[prost(string, tag = "3")]
        pub build_incremental: String,
        #[prost(int64, tag = "4")]
        pub timestamp: i64,
        #[prost(string, tag = "5")]
        pub sdk_level: String,
        #[prost(string, tag = "6")]
        pub security_patch_level: String,
        #[prost(message, repeated, tag = "7")]
        pub partition_state: Vec<PartitionState>,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(super) struct PartitionState {
        #[prost(string, tag = "1")]
        pub partition_name: String,
        #[prost(string, repeated, tag = "2")]
        pub device: Vec<String>,
        #[prost(string, repeated, tag = "3")]
        pub build: Vec<String>,
        #[prost(string, tag = "4")]
        pub version: String,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub(super) enum OtaType {
        Unknown = 0,
        Ab = 1,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntrySpan {
    pub offset: u64,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listing {
    At(EntrySpan),
    Reserved,
}

const RESERVED_SPACES: usize = 15;

pub(crate) struct PropertyFiles {
    pub payload_metadata: EntrySpan,
    pub entries: Vec<(&'static str, Listing)>,
}

impl PropertyFiles {
    pub(crate) fn texts(&self) -> PropertyFileTexts {
        let payload_metadata = (PAYLOAD_METADATA, Listing::At(self.payload_metadata));
        PropertyFileTexts {
            ab: tokens(&[[payload_metadata].as_slice(), &self.entries].concat()),
            streaming: tokens(&self.entries),
        }
    }
}

fn tokens(entries: &[(&str, Listing)]) -> String {
    entries
        .iter()
        .map(|(name, listing)| {
            let base_name = name
                .rsplit_once('/')
                .map_or(*name, |(_, base_name)| base_name);
            match listing {
                Listing::At(span) => format!("{base_name}:{}:{}", span.offset, span.size),
                Listing::Reserved => format!("{base_name}:{:RESERVED_SPACES$}", ""),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PropertyFileTexts {
    pub ab: String,
    pub streaming: String,
}

impl PropertyFileTexts {
    pub(crate) fn padded_to(&self, reserved: &Self) -> Result<Self, PackageError> {
        let pad = |key: &'static str, text: &str, reserved: &str| {
            if text.len() > reserved.len() {
                return Err(PackageError::PropertyFilesTooLong {
                    key,
                    len: text.len(),
                    reserved: reserved.len(),
                });
            }
            Ok(format!(
                "{text:reserved_len$}",
                reserved_len = reserved.len()
            ))
        };
        Ok(Self {
            ab: pad(AB_PROPERTY_FILES, &self.ab, &reserved.ab)?,
            streaming: pad(
                STREAMING_PROPERTY_FILES,
                &self.streaming,
                &reserved.streaming,
            )?,
        })
    }

    fn by_key(&self) -> BTreeMap<&'static str, String> {
        BTreeMap::from([
            (AB_PROPERTY_FILES, self.ab.clone()),
            (STREAMING_PROPERTY_FILES, self.streaming.clone()),
        ])
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct PackageMetadata {
    pub text: Vec<u8>,
    pub proto: Vec<u8>,
}

impl PackageMetadata {
    pub(crate) fn new(facts: &PackageFacts, property_files: &PropertyFileTexts) -> Self {
        let facts = MetadataFacts {
            build: &facts.build,
            partition_builds: &facts.partition_builds,
            property_files: property_files.by_key(),
        };
        Self {
            text: facts.legacy_text().into_bytes(),
            proto: facts.proto().encode_to_vec(),
        }
    }
}

struct MetadataFacts<'a> {
    build: &'a BuildFacts,
    partition_builds: &'a BTreeMap<PartitionName, PartitionBuild>,
    property_files: BTreeMap<&'static str, String>,
}

impl MetadataFacts<'_> {
    fn proto(&self) -> proto::OtaMetadata {
        let build = self.build;
        let device = vec![build.device.as_str().to_owned()];
        proto::OtaMetadata {
            r#type: proto::OtaType::Ab.into(),
            property_files: self
                .property_files
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone()))
                .collect(),
            precondition: Some(proto::DeviceState {
                device: device.clone(),
                ..proto::DeviceState::default()
            }),
            postcondition: Some(proto::DeviceState {
                device,
                build: vec![build.fingerprint.as_str().to_owned()],
                build_incremental: build.incremental.as_str().to_owned(),
                timestamp: build.timestamp.seconds(),
                sdk_level: build.sdk_level.to_string(),
                security_patch_level: build.security_patch_level.as_str().to_owned(),
                partition_state: self
                    .partition_builds
                    .iter()
                    .map(|(partition, build)| proto::PartitionState {
                        partition_name: partition.as_str().to_owned(),
                        device: vec![build.device.as_str().to_owned()],
                        build: vec![build.fingerprint.as_str().to_owned()],
                        version: build.timestamp.seconds().to_string(),
                    })
                    .collect(),
            }),
        }
    }

    fn legacy_text(&self) -> String {
        let build = self.build;
        let mut lines = BTreeMap::from([
            ("ota-required-cache", REQUIRED_CACHE.to_owned()),
            ("ota-type", "AB".to_owned()),
            ("post-build", build.fingerprint.to_string()),
            ("post-build-incremental", build.incremental.to_string()),
            ("post-sdk-level", build.sdk_level.to_string()),
            (
                "post-security-patch-level",
                build.security_patch_level.to_string(),
            ),
            ("post-timestamp", build.timestamp.seconds().to_string()),
            ("pre-device", build.device.to_string()),
        ]);
        lines.extend(self.property_files.clone());
        lines
            .iter()
            .map(|(key, value)| key_value_line(key, value))
            .collect()
    }
}

pub(crate) fn key_value_line(key: &str, value: &str) -> String {
    [key, "=", value, "\n"].concat()
}

/// The build of each partition in the postcondition of the OTA metadata `metadata_proto`.
///
/// # Errors
///
/// Fails when `metadata_proto` cannot be decoded, or when a partition state in it has an invalid
/// name or invalid build values.
pub fn read_partition_builds(
    metadata_proto: &[u8],
) -> Result<BTreeMap<PartitionName, PartitionBuild>, PartitionStateError> {
    proto::OtaMetadata::decode(metadata_proto)
        .map_err(PartitionStateError::Decode)?
        .postcondition
        .unwrap_or_default()
        .partition_state
        .into_iter()
        .map(partition_build)
        .collect()
}

fn partition_build(
    state: proto::PartitionState,
) -> Result<(PartitionName, PartitionBuild), PartitionStateError> {
    let partition = state
        .partition_name
        .parse::<PartitionName>()
        .map_err(PartitionStateError::PartitionName)?;
    let only_value =
        |field: &'static str, values: Vec<String>| match <[String; 1]>::try_from(values) {
            Ok([value]) => {
                value
                    .parse::<PropertyValue>()
                    .map_err(|source| PartitionStateError::InvalidValue {
                        partition: partition.clone(),
                        source,
                    })
            }
            Err(values) => Err(PartitionStateError::ValueCount {
                partition: partition.clone(),
                field,
                count: values.len(),
            }),
        };
    let build = PartitionBuild {
        device: only_value("device", state.device)?,
        fingerprint: only_value("build", state.build)?,
        timestamp: state.version.parse::<BuildTime>().map_err(|source| {
            PartitionStateError::Version {
                partition: partition.clone(),
                source,
            }
        })?,
    };
    Ok((partition, build))
}

/// Why the partition builds of OTA metadata cannot be read.
#[derive(Debug)]
pub enum PartitionStateError {
    /// The metadata is not an `OtaMetadata` message.
    Decode(prost::DecodeError),
    /// A partition state uses an invalid partition.
    PartitionName(InvalidText),
    /// A field of a partition state does not contain exactly one value.
    ValueCount {
        /// The partition of the state.
        partition: PartitionName,
        /// The name of the field.
        field: &'static str,
        /// How many values the field contains.
        count: usize,
    },
    /// A value of a partition state is not a valid property value.
    InvalidValue {
        /// The partition of the state.
        partition: PartitionName,
        /// Why the value is invalid.
        source: InvalidText,
    },
    /// The version of a partition state is not a build time.
    Version {
        /// The partition of the state.
        partition: PartitionName,
        /// Why the version is not a build time.
        source: BuildTimeError,
    },
}

impl fmt::Display for PartitionStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(source) => write!(f, "the metadata cannot be decoded: {source}"),
            Self::PartitionName(source) => {
                write!(
                    f,
                    "a partition state of the metadata does not contain a partition name: {source}"
                )
            }
            Self::ValueCount {
                partition,
                field,
                count,
            } => write!(
                f,
                "the state of {partition} in the metadata lists {count} values in {field}, and \
                 the release takes one"
            ),
            Self::InvalidValue { partition, source } => {
                write!(f, "the state of {partition} in the metadata: {source}")
            }
            Self::Version { partition, source } => write!(
                f,
                "the version of {partition} in the metadata is not the time of a build: {source}"
            ),
        }
    }
}

impl Error for PartitionStateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(source) => Some(source),
            Self::PartitionName(source) | Self::InvalidValue { source, .. } => Some(source),
            Self::Version { source, .. } => Some(source),
            Self::ValueCount { .. } => None,
        }
    }
}
