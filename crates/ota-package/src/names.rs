// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

pub use update_metadata::PAYLOAD_ENTRY;

pub(crate) const METADATA_ENTRY: &str = "META-INF/com/android/metadata";
/// The name of the OTA metadata as an `OtaMetadata` protobuf message.
pub const METADATA_PROTO_ENTRY: &str = "META-INF/com/android/metadata.pb";
/// The name of the list of APEX packages installed by the update.
pub const APEX_INFO_ENTRY: &str = "apex_info.pb";
/// The name of the care map, which lists the blocks of each partition read by `update_verifier`
/// after the update.
pub const CARE_MAP_ENTRY: &str = "care_map.pb";
pub(crate) const PROPERTIES_ENTRY: &str = "payload_properties.txt";
/// The name of the public key of Android Verified Boot.
pub const AVB_PUBLIC_KEY_ENTRY: &str = "pkmd.bin";
/// The name of the certificate of the key that signed the package.
pub const CERTIFICATE_ENTRY: &str = "META-INF/com/android/otacert";
