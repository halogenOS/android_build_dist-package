// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only
//! A solid archive of three images built by the test, split into two parts.

use std::io::{Cursor, Read};
use std::ops::Range;

use lzma_rust2::Lzma2Reader;
use sevenz_rust2::encoder_options::Lzma2Options;
use sevenz_rust2::{
    ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, SourceReader,
};

use crate::chunk_header::END;
use crate::{
    ArchiveError, Decoded, DecoderStart, ForwardWalk, ImageArchive, ImageRanges, StreamPosition,
    WalkedStarts,
};

/// Bytes that differ from image to image, `len` of them.
fn image_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|n| u8::try_from(n % 251).unwrap() ^ seed)
        .collect()
}

/// The archive of `images` in one solid block, cut into two parts at
/// `cut`.
fn split_archive(images: &[(&str, Vec<u8>)], cut: usize) -> Vec<Cursor<Vec<u8>>> {
    split_archive_coded(images, cut, EncoderConfiguration::new(EncoderMethod::LZMA2))
}

/// The archive of `images` in one solid block coded with `method`, cut into
/// two parts at `cut`.
fn split_archive_coded(
    images: &[(&str, Vec<u8>)],
    cut: usize,
    method: EncoderConfiguration,
) -> Vec<Cursor<Vec<u8>>> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let _writer = writer.set_content_methods(vec![method]);
    let _written = writer
        .push_archive_entries(
            images
                .iter()
                .map(|(name, _)| ArchiveEntry::new_file(name))
                .collect(),
            images
                .iter()
                .map(|(_, bytes)| SourceReader::new(bytes.as_slice()))
                .collect(),
        )
        .unwrap();
    let archive = writer.finish().unwrap().into_inner();
    let (first, second) = archive.split_at(cut.min(archive.len()));
    vec![Cursor::new(first.to_vec()), Cursor::new(second.to_vec())]
}

#[test]
fn extracts_an_image_after_the_images_before_it_in_its_block() {
    let images = [
        ("system.img", image_bytes(1, 300_000)),
        ("vendor.img", image_bytes(2, 200_000)),
        ("odm.img", image_bytes(3, 1000)),
    ];
    let parts = split_archive(&images, 100);
    let archive = ImageArchive::open(parts.clone()).unwrap();
    assert_eq!(archive.image_len("vendor").unwrap(), 200_000);

    let mut image = Vec::new();
    let mut last = None;
    let written = archive
        .extract_image(parts, "vendor", &mut image, &mut |decoded| {
            last = Some(decoded);
        })
        .unwrap();

    assert_eq!(written, 200_000);
    assert_eq!(image, images[1].1);
    assert_eq!(
        last,
        Some(Decoded {
            done: 500_000,
            total: 500_000
        })
    );
}

#[test]
fn refuses_a_partition_without_an_image() {
    let archive = ImageArchive::open(split_archive(&[("vendor.img", vec![1; 10])], 40)).unwrap();
    assert!(matches!(
        archive.image_len("product"),
        Err(ArchiveError::ImageMissing { partition }) if partition == "product"
    ));
}

/// The unpacked bytes after which the LZMA2 encoder of [`reset_archive`]
/// resets its dictionary.
const RUN_LEN: u64 = 1 << 18;

/// Bytes of four random bits each, `len` of them from `seed`, which LZMA2
/// packs to about half, so that the encoder ends its chunks at their packed
/// length limit and passes the reset distance of [`reset_archive`] between
/// them.
fn half_packing_bytes(seed: u64, len: usize) -> Vec<u8> {
    // xorshift64, by George Marsaglia, https://doi.org/10.18637/jss.v008.i14
    let mut state = seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[4] & 0x0f
        })
        .collect()
}

/// The images of [`reset_archive`]: vendor starts in the second run and ends
/// in the fourth, odm starts in the fourth and ends with the block in the
/// sixth.
fn reset_images() -> [(&'static str, Vec<u8>); 3] {
    [
        ("system.img", half_packing_bytes(1, 300_000)),
        ("vendor.img", half_packing_bytes(2, 700_000)),
        ("odm.img", half_packing_bytes(3, 400_000)),
    ]
}

/// The archive of `images` in one LZMA2 stream that resets its dictionary
/// every [`RUN_LEN`] bytes.
fn reset_archive(images: &[(&str, Vec<u8>)]) -> Vec<Cursor<Vec<u8>>> {
    let mut lzma2 = Lzma2Options::from_level_mt(0, 1, RUN_LEN);
    lzma2.set_dictionary_size(1 << 16);
    split_archive_coded(images, 1000, lzma2.into())
}

/// The bytes of `parts`, joined.
fn joined(parts: &[Cursor<Vec<u8>>]) -> Vec<u8> {
    parts.iter().flat_map(Cursor::get_ref).copied().collect()
}

/// The bytes of `bytes` at the offsets `range`.
fn bytes_at(bytes: &[u8], range: Range<u64>) -> &[u8] {
    &bytes[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()]
}

/// The decoder starts that the forward walk over the image of `partition`
/// passes in `archive`, whose bytes are `bytes`, handed in 4096 bytes at a
/// time, and how many bytes of the block the walk took.
fn walk_forward(archive: &ImageArchive, bytes: &[u8], partition: &str) -> (WalkedStarts, u64) {
    let image = archive.image_in_block(partition).unwrap();
    let mut walk = ForwardWalk::new(partition, image.packed.clone(), Some(image.unpacked));
    let mut taken = 0;
    for piece in bytes_at(bytes, image.packed.clone()).chunks(4096) {
        taken += walk.take(piece).unwrap() as u64;
        if walk.is_complete() {
            return (walk.walked_starts().unwrap(), taken);
        }
    }
    panic!("the forward walk over {partition} never completed");
}

/// The first decoder start that the reset search of the image of
/// `partition`, which ends with its block, finds in `bytes`.
fn find_reset(archive: &ImageArchive, bytes: &[u8], partition: &str) -> DecoderStart {
    let ImageRanges::ToBlockEnd(mut search) = archive.image_ranges(partition).unwrap() else {
        panic!("{partition} does not end with its block");
    };
    loop {
        let piece = bytes_at(bytes, search.next_piece(4096).unwrap()).to_vec();
        if let Some(start) = search.read_piece(piece).into_iter().next() {
            return start;
        }
    }
}

#[test]
fn the_walk_from_the_block_start_gives_the_starts_of_the_forward_walk() {
    let parts = reset_archive(&reset_images());
    let archive = ImageArchive::open(parts.clone()).unwrap();
    let start = archive.block_start("vendor").unwrap();

    let walked = archive.walk_starts(parts.clone(), &start).unwrap().unwrap();

    let (forward, _) = walk_forward(&archive, &joined(&parts), "vendor");
    assert_eq!(walked, forward);
    assert_eq!(walked.image(), 300_000..1_000_000);
    assert!(walked.positions().len() > 1, "the image spans several runs");
    assert!(walked.positions()[0].unpacked() <= 300_000);
    assert!(walked.positions()[1].unpacked() > 300_000);
}

#[test]
fn the_walk_from_a_found_reset_gives_the_starts_of_the_forward_walk() {
    let parts = reset_archive(&reset_images());
    let bytes = joined(&parts);
    let archive = ImageArchive::open(parts.clone()).unwrap();
    let reset = find_reset(&archive, &bytes, "odm");

    let from_reset = archive.walk_starts(parts.clone(), &reset).unwrap().unwrap();

    let from_block_start = archive
        .walk_starts(parts, &archive.block_start("odm").unwrap())
        .unwrap()
        .unwrap();
    let (forward, _) = walk_forward(&archive, &bytes, "odm");
    assert_eq!(from_reset, forward);
    assert_eq!(from_block_start, forward);
    assert_eq!(from_reset.positions()[0], reset.position());
    assert!(
        from_reset.positions().len() > 1,
        "the image spans several runs"
    );
}

#[test]
fn the_walk_ends_right_after_the_chunk_with_the_last_byte_of_the_image() {
    let images = reset_images();
    let parts = reset_archive(&images);
    let bytes = joined(&parts);
    let archive = ImageArchive::open(parts.clone()).unwrap();

    let walked = archive
        .walk_starts(parts, &archive.block_start("vendor").unwrap())
        .unwrap()
        .unwrap();

    // The stream from the last start up to the end is whole chunks: it
    // decodes, with an end marker after it, to the bytes of the block there.
    let last = *walked.positions().last().unwrap();
    let end = walked.end();
    let run = bytes_at(&bytes, last.packed()..end.packed());
    let mut decoded = Vec::new();
    let _decoded_len = Lzma2Reader::new(run.chain(&[END][..]), 1 << 16, None)
        .read_to_end(&mut decoded)
        .unwrap();
    let block: Vec<u8> = images.iter().flat_map(|(_, image)| image.clone()).collect();
    assert_eq!(decoded, bytes_at(&block, last.unpacked()..end.unpacked()));
    assert!(end.unpacked() >= walked.image().end);
    // The forward walk takes the bytes of the block up to the end of the
    // chunk with the last byte of the image, which a range download fetches.
    let (_, taken) = walk_forward(&archive, &bytes, "vendor");
    let block_start = archive.block_start("vendor").unwrap().position();
    assert_eq!(end.packed(), block_start.packed() + taken);
}

#[test]
fn a_block_without_resets_of_the_dictionary_has_no_walked_starts() {
    for method in [EncoderMethod::COPY, EncoderMethod::LZMA] {
        let parts = split_archive_coded(&reset_images(), 1000, EncoderConfiguration::new(method));
        let archive = ImageArchive::open(parts.clone()).unwrap();

        let walked = archive
            .walk_starts(parts, &archive.block_start("vendor").unwrap())
            .unwrap();

        assert_eq!(walked, None, "{method:?}");
    }
}

#[test]
fn an_image_reader_from_walked_starts_with_later_resets_reads_the_image() {
    let images = reset_images();
    let parts = reset_archive(&images);
    let archive = ImageArchive::open(parts.clone()).unwrap();
    let reset = find_reset(&archive, &joined(&parts), "odm");
    let walked = archive.walk_starts(parts.clone(), &reset).unwrap().unwrap();
    assert!(walked.positions().len() > 1, "the image spans several runs");

    let mut reader = archive.image_reader_from_walk(parts, &walked).unwrap();

    let odm = &images[2].1;
    for (offset, len) in [(390_000, 10_000), (0, 5000), (200_000, 120_000)] {
        let mut read = vec![0; len];
        reader.read_at(offset as u64, &mut read).unwrap();
        assert_eq!(read, odm[offset..offset + len], "at {offset}");
    }
}

#[test]
fn a_decoder_start_after_its_image_is_refused() {
    let parts = reset_archive(&reset_images());
    let bytes = joined(&parts);
    let archive = ImageArchive::open(parts.clone()).unwrap();
    let after_vendor = DecoderStart {
        partition: "vendor".to_owned(),
        ..find_reset(&archive, &bytes, "odm")
    };

    let walked = archive.walk_starts(parts, &after_vendor);

    assert!(matches!(
        walked,
        Err(ArchiveError::NoDecoderStart { partition }) if partition == "vendor"
    ));
}

#[test]
fn a_decoder_start_outside_the_block_is_refused() {
    let parts = reset_archive(&reset_images());
    let archive = ImageArchive::open(parts.clone()).unwrap();
    let block_start = archive.block_start("vendor").unwrap();
    let before_block = DecoderStart {
        position: StreamPosition {
            packed: block_start.position.packed - 1,
            ..block_start.position
        },
        ..block_start
    };

    let walked = archive.walk_starts(parts, &before_block);

    assert!(matches!(
        walked,
        Err(ArchiveError::NoDecoderStart { partition }) if partition == "vendor"
    ));
}
