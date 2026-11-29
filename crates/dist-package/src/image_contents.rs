// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;
use std::str::FromStr;
use std::{fmt, io};

use apk_signature::split_signature;
use app_import::signed_apk_entries;
use byte_file::PathSource;
use byte_io::{Body, ByteSource, Scratch, SourceBody, read_all, to_len};
use dex_import::installed_dex_import_jar;
use fs_read::Entry;
use release::{
    ApkSignature, Base64Bytes, ChangeKind, Content, Delta, DeltaPieces, Edit, ImagePath,
    LFS_POINTER_START, PartitionName, ReleaseFile, Signature, SourceBlob, SourceChange,
    StockChange,
};
use sha256::Sha256Digest;
use zip_records::read_central_directory;

use crate::dist_folder::DistFolder;
use crate::error::{ChangeCause, CommandError, SignapkDifference};
use crate::files::read_bytes;
use crate::image_file_fault::ImageFileFault;
use crate::unfree_files::{ListedUnfreeFile, TreeDelta, TreeEdit, UnfreeFiles, UnfreeOrigin};

const DEX_IMPORT_SUFFIX: &str = ".jar";

enum DescribedFile {
    Ours { sha256: Sha256Digest },
    Unfree(Box<DescribedUnfreeFile>),
}

pub(crate) struct DescribedUnfreeFile {
    pub content: Content,
    pub ours: Rc<dyn ByteSource>,
}

pub(crate) struct ImageContents {
    pub unfree: BTreeMap<ImagePath, DescribedUnfreeFile>,
    ours: BTreeMap<Sha256Digest, ImagePath>,
    unfree_digests: BTreeMap<Sha256Digest, ImagePath>,
}

impl ImageContents {
    pub(crate) fn has_unfree_files(&self) -> bool {
        !self.unfree.is_empty()
    }
}

#[derive(Debug)]
pub(crate) struct UnfreeCopy {
    partition: PartitionName,
    path: ImagePath,
    unfree_partition: PartitionName,
    unfree_path: ImagePath,
}

impl fmt::Display for UnfreeCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            partition,
            path,
            unfree_partition,
            unfree_path,
        } = self;
        write!(
            f,
            "{path} of the {partition} image has the bytes of the unfree file {unfree_path} of the \
             {unfree_partition} image, and unfree-files.json does not list it"
        )
    }
}

pub(crate) fn check_ours_free<'a>(
    images: impl IntoIterator<Item = (&'a PartitionName, &'a ImageContents)> + Clone,
) -> Result<(), CommandError> {
    let unfree: BTreeMap<&Sha256Digest, (&PartitionName, &ImagePath)> = images
        .clone()
        .into_iter()
        .flat_map(|(partition, contents)| {
            contents
                .unfree_digests
                .iter()
                .map(move |(sha256, path)| (sha256, (partition, path)))
        })
        .collect();
    for (partition, contents) in images {
        for (sha256, path) in &contents.ours {
            if let Some(&(unfree_partition, unfree_path)) = unfree.get(sha256) {
                return Err(CommandError::OurFileUnfree(UnfreeCopy {
                    partition: partition.clone(),
                    path: path.clone(),
                    unfree_partition: unfree_partition.clone(),
                    unfree_path: unfree_path.clone(),
                }));
            }
        }
    }
    Ok(())
}

pub(crate) fn describe_image(
    partition: &PartitionName,
    entries: &[(String, Entry)],
    unfree: &mut UnfreeFiles,
    folder: &DistFolder,
    scratch: &mut Scratch,
) -> Result<ImageContents, CommandError> {
    let mut contents = ImageContents {
        unfree: BTreeMap::new(),
        ours: BTreeMap::new(),
        unfree_digests: BTreeMap::new(),
    };
    for (path, entry) in entries {
        let Entry::File { body } = entry else {
            continue;
        };
        let path = ImagePath::from_str(path).map_err(|source| CommandError::ImagePath {
            partition: partition.clone(),
            source,
        })?;
        let file = ImageFile {
            partition,
            path: &path,
            body,
        };
        match file.describe(unfree, folder, scratch)? {
            DescribedFile::Ours { sha256 } => {
                if !body.is_empty() {
                    let _first_path = contents.ours.entry(sha256).or_insert(path);
                }
            }
            DescribedFile::Unfree(unfree_file) => {
                let content = &unfree_file.content;
                let ours = content.edit().map(|edit| edit.sha256);
                for sha256 in [content.sha256(), content.fetched_file().sha256]
                    .into_iter()
                    .chain(ours)
                {
                    let _first_path = contents
                        .unfree_digests
                        .entry(sha256)
                        .or_insert_with(|| path.clone());
                }
                let _first_entry_of_path = contents.unfree.insert(path, *unfree_file);
            }
        }
    }
    Ok(contents)
}

fn signapk_difference(blob: &[u8], start: &[u8]) -> Option<SignapkDifference> {
    let entries = match signed_apk_entries(blob) {
        Ok(entries) => entries.records,
        Err(source) => return Some(SignapkDifference::Unmade(source)),
    };
    let at = entries
        .iter()
        .zip(start)
        .position(|(made, found)| made != found)
        .or_else(|| (entries.len() != start.len()).then(|| entries.len().min(start.len())))?;
    Some(SignapkDifference::Bytes { at: to_len(at) })
}

struct ImageFile<'a> {
    partition: &'a PartitionName,
    path: &'a ImagePath,
    body: &'a Rc<dyn Body>,
}

impl ImageFile<'_> {
    fn describe(
        &self,
        unfree: &mut UnfreeFiles,
        folder: &DistFolder,
        scratch: &mut Scratch,
    ) -> Result<DescribedFile, CommandError> {
        let sha256 = Sha256Digest::of_body(&**self.body, scratch)
            .map_err(|source| self.fault(ImageFileFault::Unreadable(source)))?;
        let Some(listed) = unfree.take(self.partition, self.path) else {
            return Ok(DescribedFile::Ours { sha256 });
        };
        if listed.installed_sha256 != sha256 {
            return Err(self.fault(ImageFileFault::InstalledDiffers {
                listed: listed.installed_sha256,
                found: sha256,
            }));
        }
        let described = self.describe_unfree(listed, sha256, folder, scratch)?;
        Ok(DescribedFile::Unfree(Box::new(described)))
    }

    fn describe_unfree(
        &self,
        listed: ListedUnfreeFile,
        sha256: Sha256Digest,
        folder: &DistFolder,
        scratch: &mut Scratch,
    ) -> Result<DescribedUnfreeFile, CommandError> {
        let ours = TreeCopy::open(&listed.tree, scratch)?;
        let (edit, source_size) = match &listed.edit {
            Some(TreeEdit::Delta(delta)) => (
                Some(self.copy_edit(delta, &ours, folder)?),
                delta.source_size,
            ),
            Some(TreeEdit::Fixups { source_size, .. }) => (None, *source_size),
            None if ours.sha256 == listed.source_sha256 => (None, ours.source.len()),
            None => {
                return Err(self.fault(ImageFileFault::TreeDiffers {
                    tree: listed.tree.clone(),
                    listed: listed.source_sha256,
                    found: ours.sha256,
                }));
            }
        };
        let built = ours.sha256 != sha256;
        let content = match listed.origin {
            UnfreeOrigin::Git { source, path } => {
                let blob = SourceBlob {
                    source,
                    path,
                    sha256: listed.source_sha256,
                    size: source_size,
                };
                if built {
                    let kind = self
                        .read()?
                        .source_change(blob.path.as_str(), &ours.read()?)
                        .map_err(|cause| {
                            self.fault(ImageFileFault::Changed {
                                source_path: blob.path.clone(),
                                cause,
                            })
                        })?;
                    Content::Changed {
                        blob,
                        edit,
                        change: SourceChange {
                            kind,
                            size: self.body.len(),
                        },
                        sha256,
                    }
                } else {
                    Content::Fetched { blob, edit }
                }
            }
            UnfreeOrigin::Stock {
                source,
                partition,
                path,
                stock_span,
            } => {
                let fixups = match listed.edit {
                    Some(TreeEdit::Fixups { fixups, .. }) => fixups,
                    Some(TreeEdit::Delta(_)) | None => Vec::new(),
                };
                let change = if built {
                    let kind = self
                        .read()?
                        .source_change(path.as_str(), &ours.read()?)
                        .map_err(|cause| {
                            self.fault(ImageFileFault::StockChanged {
                                tree: listed.tree.clone(),
                                cause,
                            })
                        })?;
                    Some(StockChange {
                        kind,
                        fixed_size: (!fixups.is_empty()).then(|| ours.source.len()),
                    })
                } else {
                    None
                };
                Content::Stock {
                    source,
                    partition,
                    path,
                    stock_sha256: listed.source_sha256,
                    stock_size: source_size,
                    stock_span,
                    edit,
                    fixups,
                    change,
                    sha256,
                    size: self.body.len(),
                }
            }
        };
        Ok(DescribedUnfreeFile {
            content,
            ours: ours.source,
        })
    }

    fn copy_edit(
        &self,
        delta: &TreeDelta,
        ours: &TreeCopy<'_>,
        folder: &DistFolder,
    ) -> Result<Edit, CommandError> {
        let file = read_bytes(&delta.path)?;
        let pieces = DeltaPieces::from_json(&file).map_err(|source| {
            self.fault(ImageFileFault::DeltaFile {
                delta: delta.path.clone(),
                source,
            })
        })?;
        pieces
            .check(delta.source_size, ours.source.len())
            .map_err(|fault| {
                self.fault(ImageFileFault::DeltaDoesNotFit {
                    delta: delta.path.clone(),
                    fault,
                })
            })?;
        let sha256 = Sha256Digest::of(&file);
        let file_listing = Delta::File {
            sha256,
            size: to_len(file.len()),
        };
        let inline = Delta::Inline { pieces };
        let json_len = |delta: &Delta| serde_json::to_vec(delta).map(|json| json.len());
        let delta = if json_len(&inline).map_err(CommandError::Json)?
            <= json_len(&file_listing).map_err(CommandError::Json)?
        {
            inline
        } else {
            folder.write(ReleaseFile::Delta(&sha256), &file)?;
            file_listing
        };
        Ok(Edit {
            delta,
            sha256: ours.sha256,
            size: ours.source.len(),
        })
    }

    fn read(&self) -> Result<ReadImageFile, CommandError> {
        let bytes = read_all(&**self.body)
            .map_err(|source| self.fault(ImageFileFault::Unreadable(source)))?;
        Ok(ReadImageFile {
            sha256: Sha256Digest::of(&bytes),
            bytes,
        })
    }

    fn fault(&self, fault: ImageFileFault) -> CommandError {
        CommandError::ImageFile {
            partition: self.partition.clone(),
            path: self.path.to_string(),
            fault: Box::new(fault),
        }
    }
}

struct TreeCopy<'a> {
    path: &'a Path,
    source: Rc<dyn ByteSource>,
    sha256: Sha256Digest,
}

impl<'a> TreeCopy<'a> {
    fn open(path: &'a Path, scratch: &mut Scratch) -> Result<Self, CommandError> {
        let unreadable = |source| CommandError::Read {
            path: path.to_owned(),
            source,
        };
        let source: Rc<dyn ByteSource> = Rc::new(PathSource::open(path).map_err(unreadable)?);
        let sha256 = Sha256Digest::of_body(&SourceBody::new(Rc::clone(&source)), scratch)
            .map_err(|source| unreadable(io::Error::other(source)))?;
        Ok(Self {
            path,
            source,
            sha256,
        })
    }

    fn read(&self) -> Result<Vec<u8>, CommandError> {
        read_bytes(self.path)
    }
}

struct ReadImageFile {
    bytes: Vec<u8>,
    sha256: Sha256Digest,
}

impl ReadImageFile {
    fn source_change(
        &self,
        source_path: &str,
        source_bytes: &[u8],
    ) -> Result<ChangeKind, ChangeCause> {
        if source_bytes.starts_with(LFS_POINTER_START.as_bytes()) {
            return Err(ChangeCause::LfsPointer);
        }
        if source_path.ends_with(DEX_IMPORT_SUFFIX) {
            self.dex_import(source_bytes)
        } else {
            self.signed_change(source_bytes)
        }
    }

    fn dex_import(&self, blob: &[u8]) -> Result<ChangeKind, ChangeCause> {
        let installed = installed_dex_import_jar(blob).map_err(ChangeCause::DexImport)?;
        if Sha256Digest::of(&installed) != self.sha256 {
            return Err(ChangeCause::DexImportDiffers);
        }
        Ok(ChangeKind::DexImport {})
    }

    fn signed_change(&self, blob: &[u8]) -> Result<ChangeKind, ChangeCause> {
        let part = split_signature(&self.bytes).map_err(ChangeCause::NotSigned)?;
        let start = &self.bytes[..self.bytes.len() - part.bytes.len()];
        let offset = part.offset;
        let signature = apk_signature(part.bytes, offset)?;
        if blob.starts_with(start) {
            return Ok(ChangeKind::SignatureCut { offset, signature });
        }
        match signapk_difference(blob, start) {
            None => Ok(ChangeKind::AppImport { offset, signature }),
            Some(signapk) => Err(ChangeCause::StartDiffers { offset, signapk }),
        }
    }
}

/// The bytes that the signer wrote into an APK whose bytes from `offset` to its end are `tail`.
fn apk_signature(tail: &[u8], offset: u64) -> Result<ApkSignature, ChangeCause> {
    let directory = read_central_directory(tail, offset).map_err(ChangeCause::SignedDirectory)?;
    let signer_directory_entries = directory
        .entries
        .iter()
        .filter(|entry| u64::from(entry.local_offset) >= offset)
        .flat_map(|entry| entry.bytes)
        .copied()
        .collect();
    Ok(ApkSignature {
        records_and_block: Signature::new(directory.bytes_before.to_vec()).expect(
            "a signature part starts at a record or at the signing block, never at the central \
             directory",
        ),
        signer_directory_entries: Base64Bytes::new(signer_directory_entries),
    })
}
