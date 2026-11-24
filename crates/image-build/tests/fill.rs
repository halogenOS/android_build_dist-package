// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;
use std::str::FromStr;

use byte_io::{Body, MemorySource, VecBody, to_len};
use fs_read::testing::bytes::incompressible;
use image_build::{FileToFill, ImageBuildError, build_image, mask_unfree_data};
use release::{
    Base64Bytes, Content, Delta, DeltaPiece, DeltaPieces, Edit, ImagePath, PartitionName,
    RepositoryPath, SourceBlob, SourceIndex,
};
use sha256::Sha256Digest;
use sparse_image::{raw_image, write_sparse_image};

const EROFS_IMAGE: &[u8] = include_bytes!("fixtures/erofs.simg");
const EXT4_IMAGE: &[u8] = include_bytes!("fixtures/ext4.simg");

fn files() -> Vec<(&'static str, Vec<u8>)> {
    let phrase = b"the free bytes and the unfree files\n";
    let big = phrase
        .iter()
        .copied()
        .cycle()
        .take(17 * 1024 * 1024 + 3000)
        .collect();
    let mut lines: Vec<u8> = (0..10_000)
        .flat_map(|n| format!("line {n}\n").into_bytes())
        .collect();
    lines.truncate(40_000);
    vec![
        ("big.txt", big),
        ("lines.txt", lines.clone()),
        ("lines-link.txt", lines),
        ("random.bin", incompressible(6000, 7)),
        ("short.txt", b"a short file of the image\n".to_vec()),
    ]
}

fn raw(sparse: &[u8]) -> Vec<u8> {
    let image = raw_image(Rc::new(MemorySource::new(sparse.to_vec()))).unwrap();
    let mut bytes = vec![0; usize::try_from(image.len()).unwrap()];
    image.read_at(0, &mut bytes).unwrap();
    bytes
}

fn contents(files: &[(&str, Vec<u8>)]) -> Vec<(ImagePath, Content, Vec<u8>)> {
    files
        .iter()
        .map(|(name, bytes)| {
            let blob = SourceBlob {
                source: SourceIndex(0),
                path: RepositoryPath::from_str(name).unwrap(),
                sha256: Sha256Digest::of(bytes),
                size: to_len(bytes.len()),
            };
            (
                ImagePath::from_str(name).unwrap(),
                Content::Fetched { blob, edit: None },
                bytes.clone(),
            )
        })
        .collect()
}

fn to_fill<'a>(
    contents: &'a [(ImagePath, Content, Vec<u8>)],
    delta_files: &[Vec<u8>],
) -> Vec<FileToFill<'a>> {
    contents
        .iter()
        .map(|(path, content, bytes)| {
            FileToFill::new(
                path,
                content,
                Rc::new(MemorySource::new(bytes.clone())),
                |sha256| {
                    delta_files
                        .iter()
                        .find(|file| Sha256Digest::of(file) == *sha256)
                        .map(|file| -> Rc<dyn Body> { Rc::new(VecBody::new(file.clone())) })
                        .ok_or("the delta file is missing")
                },
            )
            .unwrap()
        })
        .collect()
}

fn masked_and_filled(image: &[u8], files: &[FileToFill<'_>]) -> (Vec<u8>, Vec<u8>) {
    let masked = mask_unfree_data(Rc::new(MemorySource::new(image.to_vec())), files).unwrap();
    let mut free_bytes = Vec::new();
    write_sparse_image(&masked, &mut free_bytes).unwrap();
    let mut built = Vec::new();
    let written = build_image(
        Rc::new(MemorySource::new(free_bytes.clone())),
        files,
        &mut built,
        &mut |_written| {},
    )
    .unwrap();
    assert_eq!(written.sha256, Sha256Digest::of(&built));
    assert_eq!(written.size, to_len(built.len()));
    (free_bytes, built)
}

#[test]
fn an_erofs_image_is_built_again_from_its_free_bytes() {
    let image = raw(EROFS_IMAGE);
    let contents = contents(&files());
    let (free_bytes, built) = masked_and_filled(&image, &to_fill(&contents, &[]));
    assert!(free_bytes.len() < image.len() / 2, "the data is masked");
    assert!(built == image, "the built image has the bytes of the image");
}

#[test]
fn an_ext4_image_is_built_again_from_its_free_bytes() {
    let image = raw(EXT4_IMAGE);
    let files: Vec<_> = files()
        .into_iter()
        .filter(|(name, _)| *name != "big.txt")
        .collect();
    let contents = contents(&files);
    let (free_bytes, built) = masked_and_filled(&image, &to_fill(&contents, &[]));
    let masked = raw(&free_bytes);
    let random = &files[2].1;
    assert!(
        !masked.windows(64).any(|window| window == &random[..64]),
        "the data is masked"
    );
    assert!(built == image, "the built image has the bytes of the image");
}

#[test]
fn content_of_another_length_than_the_file_is_refused() {
    let mut files = files();
    files.retain(|(name, _)| *name == "short.txt");
    files[0].1.push(b'!');
    let contents = contents(&files);
    let image = Rc::new(MemorySource::new(raw(EXT4_IMAGE)));
    let refused = mask_unfree_data(image, &to_fill(&contents, &[])).err();
    assert!(
        matches!(
            refused,
            Some(ImageBuildError::SizeDiffers {
                image_size: 26,
                content_size: 27,
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn edited_files_are_made_from_the_fetched_file_and_our_delta() {
    let mut contents = contents(
        &files()
            .into_iter()
            .filter(|(name, _)| *name != "big.txt")
            .collect::<Vec<_>>(),
    );
    let literal = |bytes: &[u8]| DeltaPiece::Literal {
        bytes: Base64Bytes::new(bytes.to_vec()),
    };

    let stock = b"a short file of an image\n".to_vec();
    let short = contents
        .iter_mut()
        .find(|(path, ..)| path.as_str() == "short.txt");
    let (_, content, fetched) = short.unwrap();
    *content = Content::Stock {
        source: SourceIndex(1),
        partition: PartitionName::from_str("vendor").unwrap(),
        path: ImagePath::from_str("etc/short.txt").unwrap(),
        stock_sha256: Sha256Digest::of(&stock),
        stock_size: to_len(stock.len()),
        edit: Some(Edit {
            delta: Delta::Inline {
                pieces: DeltaPieces(vec![
                    DeltaPiece::Copy { offset: 0, len: 16 },
                    literal(b"the "),
                    DeltaPiece::Copy { offset: 19, len: 6 },
                ]),
            },
            sha256: content.sha256(),
            size: content.size(),
        }),
        fixups: Vec::new(),
        change: None,
        sha256: content.sha256(),
        size: content.size(),
    };
    *fetched = stock;

    let lines = contents
        .iter_mut()
        .find(|(path, ..)| path.as_str() == "lines.txt");
    let (_, content, fetched) = lines.unwrap();
    let source = [&fetched[..35], b"line five\n", &fetched[42..]].concat();
    let pieces = DeltaPieces(vec![
        DeltaPiece::Copy { offset: 0, len: 35 },
        literal(b"line 5\n"),
        DeltaPiece::Copy {
            offset: 45,
            len: to_len(fetched.len()) - 42,
        },
    ]);
    let delta_file = pieces.to_json().unwrap();
    *content = Content::Fetched {
        blob: SourceBlob {
            source: SourceIndex(0),
            path: RepositoryPath::from_str("lines.txt").unwrap(),
            sha256: Sha256Digest::of(&source),
            size: to_len(source.len()),
        },
        edit: Some(Edit {
            delta: Delta::File {
                sha256: Sha256Digest::of(&delta_file),
                size: to_len(delta_file.len()),
            },
            sha256: content.sha256(),
            size: content.size(),
        }),
    };
    *fetched = source;

    let image = raw(EXT4_IMAGE);
    let (_, built) = masked_and_filled(&image, &to_fill(&contents, &[delta_file]));
    assert!(built == image, "the built image has the bytes of the image");
}
