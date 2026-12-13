// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use release::{
    BuildFacts, InvalidText, PartitionName, Postinstall, PropertyValue, ReleaseName, Requirement,
    SuperGroup, SuperGroupName, SuperPartition,
};

use self::property_partition::{PropertyPartition, UnknownPropertyPartition};
use crate::android_info::read_requirements;
use crate::error::{BuildFileFault, CommandError};
use crate::fastboot_info::{InstallCommand, read_install_commands};
use crate::files::read_text;
use crate::raw_image::RawImage;

mod property_partition;
#[cfg(test)]
mod tests;

const MISC_INFO: &str = "META/misc_info.txt";
const AB_PARTITIONS: &str = "META/ab_partitions.txt";
const DYNAMIC_PARTITIONS_INFO: &str = "META/dynamic_partitions_info.txt";
const POSTINSTALL_CONFIG: &str = "META/postinstall_config.txt";
const USE_DYNAMIC_PARTITIONS: &str = "use_dynamic_partitions";
const SUPER_PARTITION_GROUPS: &str = "super_partition_groups";
const SUPER_METADATA_DEVICE: &str = "super_metadata_device";
const VIRTUAL_AB: &str = "virtual_ab";
const FASTBOOT_INFO: &str = "META/fastboot-info.txt";
const ANDROID_INFO: &str = "OTA/android-info.txt";
pub(crate) const SYSTEM_BUILD_PROP: &str = "SYSTEM/build.prop";
pub(crate) const BUILD_DATE: &str = "ro.build.date.utc";
const RELEASE_NAME: &str = "ro.custom.version";
const PRODUCT_DEVICE: &str = "ro.product.device";
const PRODUCT_SOURCE_ORDER: &str = "ro.product.property_source_order";
const IMAGES: &str = "IMAGES";
const RADIO: &str = "RADIO";
const SUPER_EMPTY_IMAGE: &str = "super_empty.img";

const GENERIC_FS_TYPE_PARTITIONS: [&str; 4] = ["system", "system_other", "userdata", "oem"];

#[derive(Debug)]
pub(crate) struct TargetFiles {
    directory: PathBuf,
    misc_info: KeyValues,
    pub ab_partitions: BTreeSet<PartitionName>,
    pub super_layout: Option<SuperLayout>,
    pub install: Vec<InstallCommand>,
    pub requirements: Vec<Requirement>,
    pub build: BuildFacts,
    pub release_name: ReleaseName,
    pub postinstall: BTreeMap<PartitionName, Postinstall>,
}

impl TargetFiles {
    pub(crate) fn read(directory: &Path) -> Result<Self, CommandError> {
        let text = |file: &str| read_text(&directory.join(file));
        let misc_info = KeyValues::read(MISC_INFO, &text(MISC_INFO)?);
        let super_layout = misc_info
            .flag(USE_DYNAMIC_PARTITIONS)
            .then(|| SuperLayout::read(&text(DYNAMIC_PARTITIONS_INFO)?))
            .transpose()?;
        let properties = KeyValues::read(SYSTEM_BUILD_PROP, &text(SYSTEM_BUILD_PROP)?);
        let product_build_prop = PropertyPartition::Product.build_prop_in_target_files(&misc_info);
        let product_text = read_text(&directory.join(&product_build_prop))?;
        let product_properties = KeyValues::read(product_build_prop, &product_text);
        let at = |file: &'static str| {
            move |fault| CommandError::BuildFile {
                file: PathBuf::from(file),
                fault,
            }
        };
        let install = read_install_commands(&text(FASTBOOT_INFO)?).map_err(at(FASTBOOT_INFO))?;
        if super_layout.is_none() && install.contains(&InstallCommand::UpdateSuper) {
            return Err(at(FASTBOOT_INFO)(BuildFileFault::UpdateSuperWithoutSuper {
                settings: MISC_INFO,
                key: USE_DYNAMIC_PARTITIONS,
            }));
        }
        let ab_partitions = text(AB_PARTITIONS)?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| PartitionName::from_str(line.trim()))
            .collect::<Result<_, _>>()
            .map_err(|source| at(AB_PARTITIONS)(BuildFileFault::InvalidText(source)))?;
        Ok(Self {
            directory: directory.to_owned(),
            postinstall: read_postinstall(directory, &ab_partitions)?,
            ab_partitions,
            super_layout,
            build: BuildFacts {
                device: read_product_device(directory, &misc_info, &properties)?,
                fingerprint: properties.property("ro.build.fingerprint")?,
                incremental: properties.property("ro.build.version.incremental")?,
                sdk_level: properties.number("ro.build.version.sdk")?,
                security_patch_level: properties.property("ro.build.version.security_patch")?,
                timestamp: properties.number(BUILD_DATE)?,
            },
            release_name: product_properties.release_name(RELEASE_NAME)?,
            install,
            requirements: read_requirements(&text(ANDROID_INFO)?).map_err(at(ANDROID_INFO))?,
            misc_info,
        })
    }

    pub(crate) fn open_image(&self, partition: &PartitionName) -> Result<RawImage, CommandError> {
        let name = format!("{partition}.img");
        match RawImage::open(self.directory.join(IMAGES).join(&name)) {
            Err(CommandError::Read { source, .. }) if source.kind() == ErrorKind::NotFound => {
                RawImage::open(self.directory.join(RADIO).join(name))
            }
            opened => opened,
        }
    }

    pub(crate) fn open_super_empty_image(&self) -> Result<RawImage, CommandError> {
        RawImage::open(self.directory.join(IMAGES).join(SUPER_EMPTY_IMAGE))
    }

    pub(crate) fn has_filesystem(&self, partition: &PartitionName) -> bool {
        let generic = GENERIC_FS_TYPE_PARTITIONS.contains(&partition.as_str())
            && self.misc_info.has("fs_type");
        generic || self.misc_info.has(&format!("{partition}_fs_type"))
    }

    pub(crate) fn super_partition(&self) -> Option<&SuperPartition> {
        self.super_layout
            .as_ref()
            .map(|layout| &layout.super_partition)
    }

    pub(crate) fn is_logical(&self, partition: &PartitionName) -> bool {
        self.super_partition()
            .is_some_and(|super_partition| super_partition.contains(partition))
    }
}

#[derive(Debug)]
pub(crate) struct SuperLayout {
    pub metadata_device: PartitionName,
    pub super_partition: SuperPartition,
}

impl SuperLayout {
    fn read(text: &str) -> Result<Self, CommandError> {
        let dynamic = KeyValues::read(DYNAMIC_PARTITIONS_INFO, text);
        let groups = dynamic
            .value(SUPER_PARTITION_GROUPS)?
            .split_whitespace()
            .map(|group| {
                Ok(SuperGroup {
                    name: SuperGroupName::from_str(group)
                        .map_err(|source| dynamic.fault(BuildFileFault::InvalidText(source)))?,
                    size: dynamic.number(&format!("super_{group}_group_size"))?,
                    partitions: dynamic.partitions(&format!("super_{group}_partition_list"))?,
                })
            })
            .collect::<Result<_, CommandError>>()?;
        Ok(Self {
            metadata_device: PartitionName::from_str(dynamic.value(SUPER_METADATA_DEVICE)?)
                .map_err(|source| dynamic.fault(BuildFileFault::InvalidText(source)))?,
            super_partition: SuperPartition {
                groups,
                snapshots: dynamic.flag(VIRTUAL_AB),
                compression: None,
            },
        })
    }
}

fn read_product_device(
    directory: &Path,
    misc_info: &KeyValues,
    system: &KeyValues,
) -> Result<PropertyValue, CommandError> {
    if system.has(PRODUCT_DEVICE) {
        return system.property(PRODUCT_DEVICE);
    }
    let order = match system.values.get(PRODUCT_SOURCE_ORDER) {
        Some(order) => order
            .split(',')
            .map(|name| {
                PropertyPartition::from_str(name).map_err(|UnknownPropertyPartition| {
                    system.fault(BuildFileFault::UnknownValue {
                        key: PRODUCT_SOURCE_ORDER.to_owned(),
                        value: name.to_owned(),
                    })
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => PropertyPartition::DEFAULT_SOURCE_ORDER.to_vec(),
    };
    for partition in order {
        let file = partition.build_prop_in_target_files(misc_info);
        let path = directory.join(&file);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(source) => return Err(CommandError::Read { path, source }),
        };
        let properties = KeyValues::read(file, &text);
        let key = format!("ro.product.{}.device", partition.name());
        if properties.has(&key) {
            return properties.property(&key);
        }
    }
    Err(system.fault(BuildFileFault::MissingValue(PRODUCT_DEVICE.to_owned())))
}

fn read_postinstall(
    directory: &Path,
    partitions: &BTreeSet<PartitionName>,
) -> Result<BTreeMap<PartitionName, Postinstall>, CommandError> {
    let path = directory.join(POSTINSTALL_CONFIG);
    let config = match fs::read_to_string(&path) {
        Ok(text) => KeyValues::read(POSTINSTALL_CONFIG, &text),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => return Err(CommandError::Read { path, source }),
    };
    partitions
        .iter()
        .filter(|partition| config.flag(&format!("RUN_POSTINSTALL_{partition}")))
        .map(|partition| {
            let postinstall = Postinstall {
                path: config.optional_text(&format!("POSTINSTALL_PATH_{partition}"))?,
                filesystem_type: config.optional_text(&format!("FILESYSTEM_TYPE_{partition}"))?,
                optional: config.flag(&format!("POSTINSTALL_OPTIONAL_{partition}")),
            };
            Ok((partition.clone(), postinstall))
        })
        .collect()
}

#[derive(Debug)]
struct KeyValues {
    file: PathBuf,
    values: BTreeMap<String, String>,
}

impl KeyValues {
    fn read(file: impl Into<PathBuf>, text: &str) -> Self {
        Self {
            file: file.into(),
            values: text
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
                .collect(),
        }
    }

    fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    fn fault(&self, fault: BuildFileFault) -> CommandError {
        CommandError::BuildFile {
            file: self.file.clone(),
            fault,
        }
    }

    fn value(&self, key: &str) -> Result<&str, CommandError> {
        self.values
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| self.fault(BuildFileFault::MissingValue(key.to_owned())))
    }

    fn number<T: FromStr>(&self, key: &str) -> Result<T, CommandError> {
        let value = self.value(key)?;
        value.parse().map_err(|_| {
            self.fault(BuildFileFault::InvalidNumber {
                key: key.to_owned(),
                value: value.to_owned(),
            })
        })
    }

    fn flag(&self, key: &str) -> bool {
        self.values.get(key).is_some_and(|value| value == "true")
    }

    fn property(&self, key: &str) -> Result<PropertyValue, CommandError> {
        PropertyValue::from_str(self.value(key)?)
            .map_err(|source| self.fault(BuildFileFault::InvalidText(source)))
    }

    fn optional_text<T: FromStr<Err = InvalidText>>(
        &self,
        key: &str,
    ) -> Result<Option<T>, CommandError> {
        self.values
            .get(key)
            .filter(|value| !value.is_empty())
            .map(|value| {
                T::from_str(value).map_err(|source| self.fault(BuildFileFault::InvalidText(source)))
            })
            .transpose()
    }

    fn release_name(&self, key: &str) -> Result<ReleaseName, CommandError> {
        ReleaseName::from_str(self.value(key)?)
            .map_err(|source| self.fault(BuildFileFault::InvalidText(source)))
    }

    fn partitions(&self, key: &str) -> Result<Vec<PartitionName>, CommandError> {
        self.value(key)?
            .split_whitespace()
            .map(|name| {
                PartitionName::from_str(name)
                    .map_err(|source| self.fault(BuildFileFault::InvalidText(source)))
            })
            .collect()
    }
}
