// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::path::PathBuf;
use std::str::FromStr;

use super::KeyValues;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PropertyPartition {
    Product,
    Odm,
    Vendor,
    SystemExt,
    System,
}

impl PropertyPartition {
    // RO_PRODUCT_PROPS_DEFAULT_SOURCE_ORDER in
    // https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r1/init/property_service.cpp
    // checked 2026-12-02.
    pub(super) const DEFAULT_SOURCE_ORDER: [Self; 5] = [
        Self::Product,
        Self::Odm,
        Self::Vendor,
        Self::SystemExt,
        Self::System,
    ];

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::Odm => "odm",
            Self::Vendor => "vendor",
            Self::SystemExt => "system_ext",
            Self::System => "system",
        }
    }

    // The folders of the target files come from the package_files-copy-root calls of the
    // target-files package, and the folders of partitions without an image from the
    // TARGET_COPY_OUT_* defaults, in
    // https://android.googlesource.com/platform/build/+/refs/tags/android-17.0.0_r1/core/Makefile
    // https://android.googlesource.com/platform/build/+/refs/tags/android-17.0.0_r1/core/board_config.mk
    // checked 2026-12-02.
    fn image_folder(self) -> &'static str {
        match self {
            Self::Product => "PRODUCT",
            Self::Odm => "ODM",
            Self::Vendor => "VENDOR",
            Self::SystemExt => "SYSTEM_EXT",
            Self::System => "SYSTEM",
        }
    }

    fn partition_holding_files_without_image(self) -> Option<Self> {
        match self {
            Self::Product | Self::SystemExt | Self::Vendor => Some(Self::System),
            Self::Odm => Some(Self::Vendor),
            Self::System => None,
        }
    }

    fn build_prop_in_partition(self) -> &'static str {
        match self {
            Self::Product | Self::Odm | Self::SystemExt => "etc/build.prop",
            Self::Vendor | Self::System => "build.prop",
        }
    }

    fn folder_in_target_files(self, misc_info: &KeyValues) -> PathBuf {
        match self.partition_holding_files_without_image() {
            Some(holder) if !misc_info.flag(&format!("building_{}_image", self.name())) => {
                holder.folder_in_target_files(misc_info).join(self.name())
            }
            _ => PathBuf::from(self.image_folder()),
        }
    }

    pub(super) fn build_prop_in_target_files(self, misc_info: &KeyValues) -> PathBuf {
        self.folder_in_target_files(misc_info)
            .join(self.build_prop_in_partition())
    }
}

#[derive(Debug)]
pub(super) struct UnknownPropertyPartition;

impl FromStr for PropertyPartition {
    type Err = UnknownPropertyPartition;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::DEFAULT_SOURCE_ORDER
            .into_iter()
            .find(|partition| partition.name() == name)
            .ok_or(UnknownPropertyPartition)
    }
}
