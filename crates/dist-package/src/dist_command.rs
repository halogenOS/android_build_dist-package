// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use byte_io::{ByteSource, READ_PIECE_LEN, Scratch};
use fs_read::walk;
use image_build::{FileToFill, ImageBuildError, build_image, mask_unfree_data};
use ota_package::{PayloadImage, PayloadImageSource};
use release::{
    BuiltImage, FormatVersion, Image, Package, PackageFacts, PartitionName, Release, ReleaseFile,
    ReleaseParts, SnapshotCompression, SourceBlob, Step, SuperPartition, WrittenImage,
};
use sha256::Sha256Digest;

use crate::args::DistArgs;
use crate::build_comparison::{BuildComparison, BuildMismatch};
use crate::dist_folder::DistFolder;
use crate::error::CommandError;
use crate::fastboot_info::InstallCommand;
use crate::files::open_file;
use crate::image_contents::{ImageContents, check_ours_free, describe_image};
use crate::raw_image::RawImage;
use crate::repository_sbom::repository_sbom_json;
use crate::signed_package::{SignedPackage, SignedPackageError};
use crate::target_files::{SuperLayout, TargetFiles};
use crate::uncompressed_payload::SignedUncompressedPayload;
use crate::unfree_files::{UnfreeFiles, UnfreeFilesError, UnfreeImage, UnfreeImageOrigin};

pub(crate) fn write_dist_package(args: &DistArgs) -> Result<PathBuf, CommandError> {
    let target = TargetFiles::read(&args.target_files)?;
    let sbom = repository_sbom_json(&target)?;
    let signed_package = SignedPackage::read(&args.ota_package)?;
    let super_partition = super_partition(
        target.super_layout.as_ref(),
        signed_package.snapshot_compression.as_ref(),
        &args.ota_package,
    )?;
    let uncompressed_payload = SignedUncompressedPayload::read(&args.uncompressed_ota_package)?;
    let mut unfree = UnfreeFiles::read(&args.unfree_files)?;
    if let Some(spans) = &args.stock_file_spans {
        unfree.attach_spans(spans)?;
    }
    let flashed: Vec<&PartitionName> = target
        .install
        .iter()
        .filter_map(|command| match command {
            InstallCommand::Flash { partition, .. } => Some(partition),
            InstallCommand::RebootFastboot
            | InstallCommand::UpdateSuper
            | InstallCommand::Erase { .. } => None,
        })
        .collect();
    let folder = DistFolder::create(&args.output_parent.join(target.release_name.as_str()))?;
    let super_empty = write_super_empty(&target, &folder)?;

    let partitions: BTreeSet<&PartitionName> = flashed
        .iter()
        .copied()
        .chain(&target.ab_partitions)
        .collect();
    let images = release_images(
        &partitions,
        &target,
        &folder,
        &mut unfree,
        &args.unfree_files,
    )?;
    let install = install_steps(&target, super_partition.as_ref(), super_empty.as_ref());

    let facts = PackageFacts {
        build: target.build.clone(),
        super_partition,
        ota_certificate: signed_package.certificate.clone(),
        apex_info: signed_package.apex_info.clone(),
        care_map: signed_package.care_map.clone(),
        avb_public_key: signed_package.avb_public_key.clone(),
        partition_builds: signed_package.partition_builds.clone(),
        postinstall: target.postinstall.clone(),
    };
    eprintln!("Checking the OTA package against the signed package");
    let package = signed_package
        .package(facts, payload_images(&target, &images))
        .map_err(|source| CommandError::SignedPackage {
            path: args.ota_package.clone(),
            source,
        })?;
    let uncompressed_payload = uncompressed_payload
        .check(&package.facts, payload_images(&target, &images))
        .map_err(|source| CommandError::UncompressedPayload {
            path: args.uncompressed_ota_package.clone(),
            source,
        })?;
    let metadata_file = folder.write_payload_metadata(&uncompressed_payload.metadata_file)?;
    let package = Package {
        uncompressed_payload: Some(uncompressed_payload.listed(metadata_file)),
        ..package
    };

    let parts = ReleaseParts {
        format: FormatVersion::LATEST,
        device: args.device.clone(),
        build: target.release_name.clone(),
        requirements: target.requirements.clone(),
        sources: unfree.sources().to_vec(),
        images: images
            .into_iter()
            .map(|(partition, released)| (partition, released.image))
            .collect(),
        install,
        package,
    };
    let release = Release::new(parts).map_err(CommandError::Release)?;
    check_super_groups(&target, &release)?;
    let manifest = release.to_json().map_err(CommandError::Json)?;
    folder.write(ReleaseFile::Manifest, manifest.as_bytes())?;
    folder.write(ReleaseFile::Sbom, sbom.as_bytes())?;
    folder.publish()
}

fn payload_images(
    target: &TargetFiles,
    images: &BTreeMap<PartitionName, ReleasedImage>,
) -> Vec<PayloadImageSource> {
    images
        .iter()
        .filter(|(partition, _)| target.ab_partitions.contains(*partition))
        .map(|(partition, released)| {
            let image = PayloadImage {
                partition: partition.clone(),
                size: released.bytes.len(),
                sha256: released.image.sha256(),
            };
            PayloadImageSource {
                image,
                source: Rc::clone(&released.bytes),
            }
        })
        .collect()
}

fn release_images(
    partitions: &BTreeSet<&PartitionName>,
    target: &TargetFiles,
    folder: &DistFolder,
    unfree: &mut UnfreeFiles,
    unfree_files: &Path,
) -> Result<BTreeMap<PartitionName, ReleasedImage>, CommandError> {
    let mut images: BTreeMap<PartitionName, ReleasedImage> = BTreeMap::new();
    for partition in partitions {
        if let Some(unfree_image) = unfree.take_image(partition) {
            let image = fetched_image(target, partition, unfree_image, unfree_files)?;
            let _first_image = images.insert((*partition).clone(), image);
        }
    }

    let dist_images = partitions
        .iter()
        .filter(|partition| !images.contains_key(**partition) && target.has_filesystem(partition))
        .map(|partition| DistImage {
            partition,
            target,
            folder,
        });
    let described = describe_images(dist_images, unfree, unfree_files)?;

    let mut opened_shipped: BTreeMap<PartitionName, RawImage> = BTreeMap::new();
    for (dist_image, image) in described {
        let partition = dist_image.partition.clone();
        if image.contents.has_unfree_files() {
            let _first_image = images.insert(partition, dist_image.build(image)?);
        } else {
            eprintln!("{partition}: shipped, it contains no unfree file");
            let _first_image = opened_shipped.insert(partition, image.raw);
        }
    }

    let shipped: Vec<&PartitionName> = partitions
        .iter()
        .copied()
        .filter(|partition| !images.contains_key(*partition))
        .collect();
    for partition in shipped {
        let raw = match opened_shipped.remove(partition) {
            Some(raw) => raw,
            None => target.open_image(partition)?,
        };
        let written = folder.write_image(ReleaseFile::Image(partition), &raw)?;
        let file = open_file(&folder.file_path(ReleaseFile::Image(partition)))?;
        let image = ReleasedImage::shipped(written, Rc::new(file));
        let _first_image = images.insert(partition.clone(), image);
    }
    Ok(images)
}

fn describe_images<'a>(
    dist_images: impl Iterator<Item = DistImage<'a>>,
    unfree: &mut UnfreeFiles,
    unfree_files: &Path,
) -> Result<Vec<(DistImage<'a>, DescribedImage)>, CommandError> {
    let mut described = Vec::new();
    for dist_image in dist_images {
        let image = dist_image.describe(unfree)?;
        described.push((dist_image, image));
    }
    unfree.check_all_found(unfree_files)?;
    check_ours_free(
        described
            .iter()
            .map(|(dist_image, image)| (dist_image.partition, &image.contents)),
    )?;
    Ok(described)
}

fn fetched_image(
    target: &TargetFiles,
    partition: &PartitionName,
    unfree: UnfreeImage,
    unfree_files: &Path,
) -> Result<ReleasedImage, CommandError> {
    let raw = target.open_image(partition)?;
    let sha256 = Sha256Digest::of_body(&raw.body(), &mut Scratch::new(READ_PIECE_LEN))
        .map_err(|source| raw.read_error(source))?;
    if unfree.source_sha256 != sha256 {
        return Err(CommandError::UnfreeFiles {
            path: unfree_files.to_owned(),
            source: UnfreeFilesError::ImageDiffers {
                partition: partition.clone(),
                source_sha256: unfree.source_sha256,
                image_sha256: sha256,
            },
        });
    }
    eprintln!("{partition}: same as its public source, the page downloads it from there");
    let size = raw.source.len();
    let image = match unfree.origin {
        UnfreeImageOrigin::Git { source, path } => Image::Fetched {
            blob: SourceBlob {
                source,
                path,
                sha256,
                size,
            },
        },
        UnfreeImageOrigin::Stock {
            source,
            partition: stock_partition,
        } => Image::Stock {
            source,
            partition: stock_partition,
            sha256,
            size,
        },
    };
    Ok(ReleasedImage {
        image,
        bytes: raw.source,
    })
}

struct SuperEmpty {
    metadata_device: PartitionName,
    sha256: Sha256Digest,
    size: u64,
}

fn write_super_empty(
    target: &TargetFiles,
    folder: &DistFolder,
) -> Result<Option<SuperEmpty>, CommandError> {
    let Some(layout) = target
        .super_layout
        .as_ref()
        .filter(|_| target.install.contains(&InstallCommand::UpdateSuper))
    else {
        return Ok(None);
    };
    let written = folder.write_image(ReleaseFile::SuperEmpty, &target.open_super_empty_image()?)?;
    Ok(Some(SuperEmpty {
        metadata_device: layout.metadata_device.clone(),
        sha256: written.sha256,
        size: written.size,
    }))
}

fn install_steps(
    target: &TargetFiles,
    super_partition: Option<&SuperPartition>,
    super_empty: Option<&SuperEmpty>,
) -> Vec<Step> {
    target
        .install
        .iter()
        .map(|command| match command {
            InstallCommand::Flash { partition, slot } => Step::Flash {
                partition: partition.clone(),
                logical: super_partition
                    .is_some_and(|super_partition| super_partition.contains(partition)),
                slot: slot.clone(),
            },
            InstallCommand::RebootFastboot => Step::RebootFastboot,
            InstallCommand::UpdateSuper => {
                let super_empty = super_empty.expect(
                    "TargetFiles::read fails for update-super on a build without a super partition",
                );
                Step::UpdateSuper {
                    super_device: super_empty.metadata_device.clone(),
                    sha256: super_empty.sha256,
                    size: super_empty.size,
                }
            }
            InstallCommand::Erase { partition, if_wipe } => Step::Erase {
                partition: partition.clone(),
                if_wipe: *if_wipe,
            },
        })
        .collect()
}

fn super_partition(
    layout: Option<&SuperLayout>,
    compression: Option<&SnapshotCompression>,
    ota_package: &Path,
) -> Result<Option<SuperPartition>, CommandError> {
    match (layout, compression) {
        (Some(layout), compression) => Ok(Some(SuperPartition {
            groups: layout.groups.clone(),
            snapshots: layout.snapshots,
            compression: compression.cloned(),
        })),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(CommandError::SignedPackage {
            path: ota_package.to_owned(),
            source: SignedPackageError::SnapshotCompressionWithoutSuper,
        }),
    }
}

fn check_super_groups(target: &TargetFiles, release: &Release) -> Result<(), CommandError> {
    let images = &release.parts().images;
    for group in target.super_layout.iter().flat_map(|layout| &layout.groups) {
        let needed: u64 = group
            .partitions
            .iter()
            .filter_map(|partition| images.get(partition))
            .map(Image::size)
            .sum();
        if needed > group.size {
            return Err(CommandError::SuperGroupFull {
                group: group.name.clone(),
                needed,
                size: group.size,
            });
        }
    }
    Ok(())
}

struct ReleasedImage {
    image: Image,
    bytes: Rc<dyn ByteSource>,
}

impl ReleasedImage {
    fn shipped(written: WrittenImage, source: Rc<dyn ByteSource>) -> Self {
        Self {
            image: Image::Shipped {
                sha256: written.sha256,
                size: written.size,
            },
            bytes: source,
        }
    }
}

struct DescribedImage {
    raw: RawImage,
    contents: ImageContents,
}

struct DistImage<'a> {
    partition: &'a PartitionName,
    target: &'a TargetFiles,
    folder: &'a DistFolder,
}

impl DistImage<'_> {
    fn describe(&self, unfree: &mut UnfreeFiles) -> Result<DescribedImage, CommandError> {
        let partition = self.partition;
        let raw = self.target.open_image(partition)?;
        let entries = walk(Rc::clone(&raw.source)).map_err(|source| CommandError::Walk {
            partition: partition.clone(),
            source,
        })?;
        let mut scratch = Scratch::new(READ_PIECE_LEN);
        let contents = describe_image(partition, &entries, unfree, self.folder, &mut scratch)?;
        Ok(DescribedImage { raw, contents })
    }

    fn build(&self, described: DescribedImage) -> Result<ReleasedImage, CommandError> {
        let DescribedImage { raw, contents } = described;
        eprintln!(
            "{}: building from its free bytes and {} unfree files",
            self.partition,
            contents.unfree.len()
        );
        let files: Vec<FileToFill<'_>> = contents
            .unfree
            .iter()
            .map(|(path, file)| {
                FileToFill::from_our_copy(path, &file.content, Rc::clone(&file.ours))
            })
            .collect();
        let free_bytes = self.write_free_bytes_file(&raw, &files)?;
        let written = self.build_and_compare(&raw, &files)?;
        eprintln!("{}: built, the bytes of the build", self.partition);
        Ok(ReleasedImage {
            image: Image::Built(BuiltImage {
                size: written.size,
                sha256: written.sha256,
                free_bytes,
                unfree_files: contents
                    .unfree
                    .into_iter()
                    .map(|(path, file)| (path, file.content))
                    .collect(),
            }),
            bytes: Rc::clone(&raw.source),
        })
    }

    fn write_free_bytes_file(
        &self,
        raw: &RawImage,
        files: &[FileToFill<'_>],
    ) -> Result<WrittenImage, CommandError> {
        let masked = mask_unfree_data(Rc::clone(&raw.source), files)
            .map_err(|source| self.build_error(source))?;
        self.folder.write_free_bytes(self.partition, &masked)
    }

    fn build_and_compare(
        &self,
        raw: &RawImage,
        files: &[FileToFill<'_>],
    ) -> Result<WrittenImage, CommandError> {
        let free_bytes = open_file(
            &self
                .folder
                .file_path(ReleaseFile::FreeBytes(self.partition)),
        )?;
        let mut comparison = BuildComparison::new(&*raw.source);
        let written = build_image(
            Rc::new(free_bytes),
            files,
            &mut comparison,
            &mut |_written| {},
        )
        .map_err(|source| match source {
            ImageBuildError::Output(error) => self.comparison_error(raw, error),
            source => self.build_error(source),
        })?;
        comparison
            .check_complete()
            .map_err(|mismatch| self.mismatch_error(raw, mismatch))?;
        Ok(written)
    }

    fn comparison_error(&self, raw: &RawImage, error: io::Error) -> CommandError {
        match error.downcast::<BuildMismatch>() {
            Ok(mismatch) => self.mismatch_error(raw, mismatch),
            Err(error) => self.build_error(ImageBuildError::Output(error)),
        }
    }

    fn mismatch_error(&self, raw: &RawImage, mismatch: BuildMismatch) -> CommandError {
        match mismatch {
            BuildMismatch::Differs { offset } => CommandError::ImageBytesDiffer {
                partition: self.partition.clone(),
                offset,
            },
            BuildMismatch::ReadBuild(source) => raw.read_error(source),
        }
    }

    fn build_error(&self, source: ImageBuildError) -> CommandError {
        CommandError::BuildImage {
            partition: self.partition.clone(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::str::FromStr;

    use failure_text::REPORT_DEFECT;
    use release::{PartitionName, SnapshotCompression, SuperGroup, SuperGroupName, SuperPartition};

    use super::super_partition;
    use crate::error::CommandError;
    use crate::signed_package::SignedPackageError;
    use crate::target_files::SuperLayout;

    fn sample_layout() -> SuperLayout {
        SuperLayout {
            metadata_device: PartitionName::from_str("super").unwrap(),
            groups: vec![SuperGroup {
                name: SuperGroupName::from_str("main").unwrap(),
                size: 8192,
                partitions: vec![PartitionName::from_str("system").unwrap()],
            }],
            snapshots: true,
        }
    }

    fn sample_compression() -> SnapshotCompression {
        SnapshotCompression {
            enabled: Some(true),
            compression_param: Some("gz".to_owned()),
            ..SnapshotCompression::default()
        }
    }

    #[test]
    fn combines_super_layout_with_optional_snapshot_compression() {
        let layout = sample_layout();
        let compression = sample_compression();
        let ota_path = Path::new("ota.zip");

        assert_eq!(super_partition(None, None, ota_path).unwrap(), None);
        assert_eq!(
            super_partition(Some(&layout), None, ota_path).unwrap(),
            Some(SuperPartition {
                groups: layout.groups.clone(),
                snapshots: layout.snapshots,
                compression: None,
            })
        );
        assert_eq!(
            super_partition(Some(&layout), Some(&compression), ota_path).unwrap(),
            Some(SuperPartition {
                groups: layout.groups.clone(),
                snapshots: layout.snapshots,
                compression: Some(compression),
            })
        );
    }

    #[test]
    fn refuses_snapshot_compression_when_target_files_has_no_super_layout() {
        let compression = sample_compression();
        let ota_path = Path::new("mismatched-ota.zip");
        let error = super_partition(None, Some(&compression), ota_path).unwrap_err();

        assert!(matches!(
            &error,
            CommandError::SignedPackage {
                path,
                source: SignedPackageError::SnapshotCompressionWithoutSuper,
            } if path == ota_path
        ));
        assert_ne!(error.next_step(), REPORT_DEFECT);
        assert!(error.next_step().contains("--ota-package"));
    }
}
