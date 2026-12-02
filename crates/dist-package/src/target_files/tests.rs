// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::path::Path;

use super::TargetFiles;
use crate::error::{BuildFileFault, CommandError};
use crate::temp_folder::TempFolder;

const RELEASE: &str = "release-of-the-product-partition";

struct TargetFilesFolder(TempFolder);

impl TargetFilesFolder {
    fn new(test: &str, partitions_with_images: &[&str]) -> Self {
        let folder = Self(TempFolder::new(&format!("target-files-{test}")));
        let misc_info = partitions_with_images
            .iter()
            .map(|partition| format!("building_{partition}_image=true"))
            .collect::<Vec<_>>()
            .join("\n");
        folder.write("META/misc_info.txt", &misc_info);
        folder.write("META/ab_partitions.txt", "system\n");
        folder.write("META/fastboot-info.txt", "version 1\nflash system\n");
        folder.write("OTA/android-info.txt", "require board=board\n");
        folder.write(
            "SYSTEM/build.prop",
            "ro.build.fingerprint=maker/device/device:17/CP2A/1:userdebug/test-keys\n\
             ro.build.version.incremental=1\n\
             ro.build.version.sdk=37\n\
             ro.build.version.security_patch=2026-11-05\n\
             ro.build.date.utc=1796176692\n",
        );
        folder
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.0.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn add_to_system_build_prop(&self, line: &str) {
        let path = self.0.path().join("SYSTEM/build.prop");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(path, format!("{text}{line}\n")).unwrap();
    }

    fn read(&self) -> Result<TargetFiles, CommandError> {
        TargetFiles::read(self.0.path())
    }
}

fn release_line(release: &str) -> String {
    format!("ro.custom.version={release}\n")
}

fn device_line(partition: &str, device: &str) -> String {
    format!("ro.product.{partition}.device={device}\n")
}

#[test]
fn product_properties_of_a_build_without_a_product_image_come_from_the_system_folder() {
    let target = TargetFilesFolder::new("product-in-system", &["system", "vendor"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.write("VENDOR/build.prop", &device_line("vendor", "vendor-device"));

    let read = target.read().unwrap();

    assert_eq!(read.release_name.as_str(), RELEASE);
}

#[test]
fn product_properties_of_a_build_with_a_product_image_come_from_the_product_folder() {
    let target = TargetFilesFolder::new("product-image", &["system", "product"]);
    target.write("PRODUCT/etc/build.prop", &release_line(RELEASE));
    target.write(
        "SYSTEM/product/etc/build.prop",
        &release_line("release-of-the-system-folder"),
    );
    target.add_to_system_build_prop("ro.product.device=device");

    let read = target.read().unwrap();

    assert_eq!(read.release_name.as_str(), RELEASE);
}

#[test]
fn the_device_of_an_odm_without_an_image_comes_from_the_vendor_folder() {
    let target = TargetFilesFolder::new("odm-in-vendor", &["system", "vendor"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.write(
        "VENDOR/odm/etc/build.prop",
        &device_line("odm", "odm-device"),
    );
    target.write("VENDOR/build.prop", &device_line("vendor", "vendor-device"));

    let read = target.read().unwrap();

    assert_eq!(read.build.device.as_str(), "odm-device");
}

#[test]
fn the_device_of_an_odm_with_an_image_comes_from_the_odm_folder() {
    let target = TargetFilesFolder::new("odm-image", &["system", "vendor", "odm"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.write("ODM/etc/build.prop", &device_line("odm", "odm-device"));
    target.write(
        "VENDOR/odm/etc/build.prop",
        &device_line("odm", "device-of-the-vendor-folder"),
    );

    let read = target.read().unwrap();

    assert_eq!(read.build.device.as_str(), "odm-device");
}

#[test]
fn the_device_of_a_system_ext_without_an_image_comes_from_the_system_folder() {
    let target = TargetFilesFolder::new("system-ext-in-system", &["system", "vendor"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.write(
        "SYSTEM/system_ext/etc/build.prop",
        &device_line("system_ext", "system-ext-device"),
    );
    target.add_to_system_build_prop("ro.product.property_source_order=system_ext,system");

    let read = target.read().unwrap();

    assert_eq!(read.build.device.as_str(), "system-ext-device");
}

#[test]
fn the_device_of_an_odm_without_an_image_in_a_vendor_without_an_image_comes_from_the_system_folder()
{
    let target = TargetFilesFolder::new("odm-in-vendor-in-system", &["system"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.write(
        "SYSTEM/vendor/odm/etc/build.prop",
        &device_line("odm", "odm-device"),
    );

    let read = target.read().unwrap();

    assert_eq!(read.build.device.as_str(), "odm-device");
}

#[test]
fn a_source_order_naming_a_partition_without_properties_is_refused() {
    let target = TargetFilesFolder::new("unknown-source", &["system"]);
    target.write("SYSTEM/product/etc/build.prop", &release_line(RELEASE));
    target.add_to_system_build_prop("ro.product.property_source_order=system,boot");

    let refusal = target.read().unwrap_err();

    let CommandError::BuildFile {
        file,
        fault: BuildFileFault::UnknownValue { value, .. },
    } = refusal
    else {
        panic!("the refusal is not about the source order: {refusal}");
    };
    assert_eq!(file, Path::new("SYSTEM/build.prop"));
    assert_eq!(value, "boot");
}
