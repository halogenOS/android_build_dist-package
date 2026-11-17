// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;

use sha256::Sha256Digest;

use crate::{BuiltImage, Content, FetchedFile, Origin, PartitionName};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredFile<'a> {
    pub origin: Origin<'a>,
    pub sha256: Sha256Digest,
    pub size: u64,
    pub offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileStore<'a> {
    files: BTreeMap<Sha256Digest, StoredFile<'a>>,
}

impl<'a> FileStore<'a> {
    fn laid_out(files: impl IntoIterator<Item = FetchedFile<'a>>) -> Self {
        let mut by_digest = BTreeMap::new();
        for file in files {
            let _first = by_digest.entry(file.sha256).or_insert(file);
        }
        let mut offset = 0;
        let files = by_digest
            .into_iter()
            .map(|(sha256, file)| {
                let stored = StoredFile {
                    origin: file.origin,
                    sha256,
                    size: file.size,
                    offset,
                };
                offset += file.size;
                (sha256, stored)
            })
            .collect();
        Self { files }
    }

    pub fn files(&self) -> impl Iterator<Item = &StoredFile<'a>> {
        self.files.values()
    }

    #[must_use]
    pub fn file(&self, sha256: &Sha256Digest) -> Option<&StoredFile<'a>> {
        self.files.get(sha256)
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.files.values().map(|file| file.size).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltImageStores<'a> {
    pub shared: FileStore<'a>,
    pub images: Vec<BuiltImageFiles<'a>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltImageFiles<'a> {
    pub partition: &'a PartitionName,
    pub image: &'a BuiltImage,
    pub unshared: FileStore<'a>,
    pub shared_used: Vec<StoredFile<'a>>,
}

impl<'a> BuiltImageStores<'a> {
    #[must_use]
    pub fn of(images: impl IntoIterator<Item = (&'a PartitionName, &'a BuiltImage)>) -> Self {
        let files: Vec<_> = images
            .into_iter()
            .map(|(partition, image)| (partition, image, distinct_files(partition, image)))
            .collect();
        let mut users = BTreeMap::<Sha256Digest, (FetchedFile<'a>, usize)>::new();
        for file in files
            .iter()
            .flat_map(|(_, _, image_files)| image_files.values())
        {
            users.entry(file.sha256).or_insert((*file, 0)).1 += 1;
        }
        let shared = FileStore::laid_out(
            users
                .into_values()
                .filter(|&(_, count)| count > 1)
                .map(|(file, _)| file),
        );
        let images = files
            .into_iter()
            .map(|(partition, image, image_files)| {
                let mut unshared = Vec::new();
                let mut shared_used = Vec::new();
                for file in image_files.into_values() {
                    match shared.file(&file.sha256) {
                        Some(stored) => shared_used.push(stored.clone()),
                        None => unshared.push(file),
                    }
                }
                BuiltImageFiles {
                    partition,
                    image,
                    unshared: FileStore::laid_out(unshared),
                    shared_used,
                }
            })
            .collect();
        Self { shared, images }
    }
}

fn distinct_files<'a>(
    partition: &'a PartitionName,
    image: &'a BuiltImage,
) -> BTreeMap<Sha256Digest, FetchedFile<'a>> {
    let mut files = BTreeMap::new();
    let contents = image.unfree_files.values().flat_map(Content::fetched_files);
    for fetched in [image.free_bytes_file(partition)]
        .into_iter()
        .chain(contents)
    {
        let _first = files.entry(fetched.sha256).or_insert(fetched);
    }
    files
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, json};

    use super::*;

    fn digest_text(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn image_of(free_byte: u8, files: &[(u8, u64)]) -> BuiltImage {
        let unfree_files: Map<_, _> = files
            .iter()
            .enumerate()
            .map(|(index, &(byte, size))| {
                let blob = json!({
                    "source": 0,
                    "path": format!("file{index}"),
                    "sha256": digest_text(byte),
                    "size": size,
                });
                let file = json!({"kind": "fetched", "blob": blob});
                (format!("file{index}"), file)
            })
            .collect();
        serde_json::from_value(json!({
            "size": 4096,
            "sha256": digest_text(0),
            "free_bytes": {"sha256": digest_text(free_byte), "size": 5},
            "unfree_files": unfree_files,
        }))
        .unwrap()
    }

    fn sizes(store: &FileStore<'_>) -> Vec<u64> {
        store.files().map(|file| file.size).collect()
    }

    #[test]
    fn a_file_of_several_images_lies_once_in_the_shared_store() {
        let partitions: Vec<PartitionName> = ["first", "second", "third"]
            .iter()
            .map(|name| serde_json::from_value(json!(name)).unwrap())
            .collect();
        let first = image_of(5, &[(1, 10), (2, 20)]);
        let second = image_of(6, &[(2, 20), (3, 30), (2, 20)]);
        let third = image_of(7, &[(2, 20), (3, 30), (4, 40)]);
        let stores = BuiltImageStores::of(partitions.iter().zip([&first, &second, &third]));

        assert_eq!(sizes(&stores.shared), [20, 30]);
        let unshared: Vec<_> = stores
            .images
            .iter()
            .map(|files| sizes(&files.unshared))
            .collect();
        assert_eq!(unshared, [vec![10, 5], vec![5], vec![40, 5]]);
        let shared_used: Vec<_> = stores
            .images
            .iter()
            .map(|files| {
                files
                    .shared_used
                    .iter()
                    .map(|file| (file.size, file.offset))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            shared_used,
            [
                vec![(20, 0)],
                vec![(20, 0), (30, 20)],
                vec![(20, 0), (30, 20)]
            ]
        );
    }
}
