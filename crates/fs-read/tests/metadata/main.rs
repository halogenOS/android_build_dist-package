//! The walk, lookup and metadata of the files of EROFS and ext4 images, and the reported faults.

mod decodes;
mod erofs_image;
mod ext4_image;
mod failures;
mod inodes;
mod lookups;
mod reads;
mod support;

use std::rc::Rc;

use byte_io::{read_all, to_len};
use file_meta::{CapabilitySet, MetadataError, Xattr};
use fs_read::testing::{ReadEntry, RecordingSource, read_in_turns, read_walk, source_of};
use fs_read::{
    Corruption, Entry, Format, FsReadError, UnsupportedLayout, walk, walk_with_metadata,
};

use erofs_image::synthetic_erofs;
use ext4_image::{file_next_to_metadata_ext4, synthetic_ext4, wide_ext4};
use support::{
    CND_GID, CND_LABEL, CND_UID, ROOT_LABEL, SELINUX_NAME, SHELL_GID, XATTR_INDEX_TRUSTED,
    assert_metadata, cnd_capabilities, find, put, put_u16, put_u32, root_entry, sorted_paths,
    source_range,
};

fn assert_corrupt(err: &FsReadError, format: Format, kind: Corruption) {
    let FsReadError::Corrupt {
        format: found_format,
        kind: found_kind,
    } = err
    else {
        panic!("expected a corrupt {format} image, got {err:?}");
    };
    assert_eq!((*found_format, *found_kind), (format, kind));
}

fn assert_unsupported(err: &FsReadError, format: Format, kind: UnsupportedLayout) {
    let FsReadError::Unsupported {
        format: found_format,
        kind: found_kind,
    } = err
    else {
        panic!("expected an unsupported {format} layout, got {err:?}");
    };
    assert_eq!((*found_format, *found_kind), (format, kind));
}

fn assert_walk_unaffected(patched: Vec<u8>, original: Vec<u8>) {
    assert_eq!(
        read_walk(&walk(source_of(patched)).unwrap()),
        read_walk(&walk(source_of(original)).unwrap())
    );
}

#[test]
fn ext4_walk_reads_mode_owner_label_and_capabilities() {
    let walked = walk_with_metadata(source_of(synthetic_ext4().bytes)).unwrap();

    assert_eq!(sorted_paths(&walked), ["bin", "bin/cnd", "link"]);
    let no_capabilities = CapabilitySet::default();
    assert_metadata(
        &root_entry(&walked),
        (0o755, 0, SHELL_GID),
        Some(ROOT_LABEL),
        no_capabilities,
    );
    assert_metadata(
        find(&walked, "bin"),
        (0o751, 0, SHELL_GID),
        Some(ROOT_LABEL),
        no_capabilities,
    );
    assert_metadata(
        find(&walked, "bin/cnd"),
        (0o755, CND_UID, CND_GID),
        Some(CND_LABEL),
        cnd_capabilities(),
    );
    assert_metadata(
        find(&walked, "link"),
        (0o755, 0, SHELL_GID),
        None,
        no_capabilities,
    );
}

#[test]
fn ext4_walk_reads_content_and_targets_next_to_the_metadata() {
    let walked = walk_with_metadata(source_of(synthetic_ext4().bytes)).unwrap();
    assert_eq!(find(&walked, "bin").entry.read(), ReadEntry::Dir);
    assert_eq!(
        find(&walked, "bin/cnd").entry.read(),
        ReadEntry::File {
            content: ext4_image::CND_CONTENT.to_vec()
        }
    );
    assert_eq!(
        find(&walked, "link").entry.read(),
        ReadEntry::Symlink {
            target: ext4_image::LINK_TARGET.to_owned()
        }
    );
}

#[test]
fn ext4_walk_without_metadata_yields_the_same_entries() {
    let with_metadata = walk_with_metadata(source_of(synthetic_ext4().bytes)).unwrap();
    let expected: Vec<(String, ReadEntry)> = with_metadata
        .entries
        .iter()
        .map(|walked| (walked.path.clone(), walked.entry.read()))
        .collect();
    assert_eq!(
        read_walk(&walk(source_of(synthetic_ext4().bytes)).unwrap()),
        expected
    );
}

#[test]
fn ext4_walk_reads_no_whole_file_and_the_body_reads_the_file_on_demand() {
    let (image, at) = file_next_to_metadata_ext4();
    let content = image.bytes[at.clone()].to_vec();
    let content_at = source_range(&at);
    let recording = Rc::new(RecordingSource::new(image.bytes));

    let entries = walk(Rc::<RecordingSource>::clone(&recording)).unwrap();
    let reads_of_the_walk = recording.read_count();

    assert!(recording.bytes_read_of(&content_at, 0) < to_len(content.len()));
    let body = entries
        .iter()
        .find_map(|(path, entry)| match entry {
            Entry::File { body } if path == ext4_image::NEXT_FILE_NAME => Some(body),
            _ => None,
        })
        .unwrap();
    assert_eq!(body.len(), to_len(content.len()));
    assert_eq!(read_all(body.as_ref()).unwrap(), content);
    assert!(recording.bytes_read_of(&content_at, reads_of_the_walk) > 0);
}

#[test]
fn an_ext4_body_can_be_opened_again_and_read_by_two_readers_at_once() {
    let entries = walk(source_of(synthetic_ext4().bytes)).unwrap();
    let body = entries
        .iter()
        .find_map(|(path, entry)| match entry {
            Entry::File { body } if path == "bin/cnd" => Some(body),
            _ => None,
        })
        .unwrap();

    assert_eq!(read_all(body.as_ref()).unwrap(), ext4_image::CND_CONTENT);
    assert_eq!(read_all(body.as_ref()).unwrap(), ext4_image::CND_CONTENT);
    let (first, second) = read_in_turns(body.as_ref());
    assert_eq!(first, ext4_image::CND_CONTENT);
    assert_eq!(second, ext4_image::CND_CONTENT);
}

#[test]
fn ext4_attribute_value_in_an_inode_of_its_own_is_unsupported() {
    let mut image = synthetic_ext4();
    let entry = image.inode_offset(ext4_image::ROOT_INODE) + ext4_image::BODY_XATTR_ENTRIES_AT;
    put_u32(
        &mut image.bytes,
        entry + ext4_image::XATTR_ENTRY_VALUE_INODE,
        99,
    );
    let err = walk_with_metadata(source_of(image.bytes.clone())).unwrap_err();
    assert_unsupported(
        &err,
        Format::Ext4,
        UnsupportedLayout::XattrValueInInode {
            xattr: Xattr::Selinux,
        },
    );
    assert_walk_unaffected(image.bytes, synthetic_ext4().bytes);
}

#[test]
fn ext4_attribute_of_another_prefix_is_skipped_whatever_its_layout() {
    let mut image = synthetic_ext4();
    let entry = image.inode_offset(ext4_image::ROOT_INODE) + ext4_image::BODY_XATTR_ENTRIES_AT;
    image.bytes[entry + ext4_image::XATTR_ENTRY_INDEX] = XATTR_INDEX_TRUSTED;
    put_u32(
        &mut image.bytes,
        entry + ext4_image::XATTR_ENTRY_VALUE_INODE,
        99,
    );
    let walked = walk_with_metadata(source_of(image.bytes)).unwrap();
    assert_metadata(
        &root_entry(&walked),
        (0o755, 0, SHELL_GID),
        None,
        CapabilitySet::default(),
    );
}

#[test]
fn ext4_attribute_block_without_magic_is_corrupt() {
    let mut image = synthetic_ext4();
    let magic = image.block_offset(ext4_image::XATTR_BLOCK) + ext4_image::XATTR_MAGIC_AT;
    put_u32(&mut image.bytes, magic, 0);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::XattrBlockMagic);
}

#[test]
fn ext4_attribute_block_past_the_end_of_the_image_is_corrupt() {
    let mut image = synthetic_ext4();
    let first_block_past_the_end = image.layout.blocks;
    image.set_attribute_block(ext4_image::ROOT_INODE, first_block_past_the_end);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::StructureReachesPastEnd);
}

#[test]
fn ext4_capability_value_of_another_revision_names_the_path() {
    let mut image = synthetic_ext4();
    let value_len = cnd_capabilities().to_xattr_value().len();
    let value = image.xattr_block_value_offset(ext4_image::XATTR_BLOCK, value_len);
    put(&mut image.bytes, value, &0x0300_0001_u32.to_le_bytes());
    let err = walk_with_metadata(source_of(image.bytes.clone())).unwrap_err();
    let FsReadError::Metadata { path, source } = err else {
        panic!("expected a metadata error, got {err:?}");
    };
    assert_eq!(path, "bin/cnd");
    assert!(matches!(
        source,
        MetadataError::CapabilityRevision {
            magic_etc: 0x0300_0001
        }
    ));
    assert_walk_unaffected(image.bytes, synthetic_ext4().bytes);
}

#[test]
fn ext4_extra_inode_size_that_is_not_a_multiple_of_four_is_corrupt() {
    let mut image = synthetic_ext4();
    let extra_size = image.inode_offset(ext4_image::ROOT_INODE) + ext4_image::INODE_EXTRA_ISIZE;
    put_u16(&mut image.bytes, extra_size, 3);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::InodeExtraSize { size: 3 });
}

#[test]
fn ext4_directory_entry_shorter_than_its_header_is_corrupt() {
    let mut image = synthetic_ext4();
    let record_len =
        image.block_offset(ext4_image::ROOT_DIR_BLOCK) + ext4_image::DIR_ENTRY_RECORD_LEN;
    put_u16(&mut image.bytes, record_len, 6);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::DirectoryEntryLength);
}

#[test]
fn ext4_extent_node_without_magic_is_corrupt() {
    let mut image = synthetic_ext4();
    let magic = image.inode_offset(ext4_image::BIN_INODE)
        + ext4_image::INODE_BLOCK_MAP
        + ext4_image::EXTENT_HEADER_MAGIC;
    put_u16(&mut image.bytes, magic, 0);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::ExtentNodeHeader);
}

#[test]
fn ext4_extent_tree_of_six_levels_is_corrupt() {
    let mut image = synthetic_ext4();
    let depth = image.inode_offset(ext4_image::BIN_INODE)
        + ext4_image::INODE_BLOCK_MAP
        + ext4_image::EXTENT_HEADER_DEPTH;
    put_u16(&mut image.bytes, depth, 6);
    let err = walk_with_metadata(source_of(image.bytes)).unwrap_err();
    assert_corrupt(&err, Format::Ext4, Corruption::ExtentTreeDepth { depth: 6 });
}

fn ext4_with_cnd_entry_leading_to(inode: u32) -> Vec<u8> {
    let mut image = synthetic_ext4();
    let entry = ext4_image::cnd_entry_offset(&image) + ext4_image::DIR_ENTRY_INODE;
    put_u32(&mut image.bytes, entry, inode);
    image.bytes
}

#[test]
fn ext4_entry_leading_to_its_parent_directory_is_a_loop() {
    let err = walk_with_metadata(source_of(ext4_with_cnd_entry_leading_to(
        ext4_image::BIN_INODE,
    )))
    .unwrap_err();
    assert_corrupt(
        &err,
        Format::Ext4,
        Corruption::DirectoryLoop {
            inode: u64::from(ext4_image::BIN_INODE),
        },
    );
}

#[test]
fn ext4_entry_leading_to_the_root_directory_is_a_loop() {
    let err = walk_with_metadata(source_of(ext4_with_cnd_entry_leading_to(
        ext4_image::ROOT_INODE,
    )))
    .unwrap_err();
    assert_corrupt(
        &err,
        Format::Ext4,
        Corruption::DirectoryLoop {
            inode: u64::from(ext4_image::ROOT_INODE),
        },
    );
}

#[test]
fn ext4_entry_leading_past_the_inode_count_is_corrupt() {
    let count = synthetic_ext4().inode_count();
    let err = walk_with_metadata(source_of(ext4_with_cnd_entry_leading_to(count + 1))).unwrap_err();
    assert_corrupt(
        &err,
        Format::Ext4,
        Corruption::InodeNumberPastCount {
            number: count + 1,
            count,
        },
    );
}

#[test]
fn ext4_directory_stored_inside_its_inode_is_unsupported() {
    let mut image = synthetic_ext4();
    image.add_inode_flag(ext4_image::BIN_INODE, ext4_image::INODE_FLAG_INLINE_DATA);
    let err = walk_with_metadata(source_of(image.bytes.clone())).unwrap_err();
    assert_unsupported(&err, Format::Ext4, UnsupportedLayout::InlineDataDirectory);
    assert_walk_unaffected(image.bytes, synthetic_ext4().bytes);
}

#[test]
fn ext4_meta_block_groups_are_refused_when_the_image_loads() {
    let mut image = synthetic_ext4();
    image.add_incompat_feature(ext4_image::INCOMPAT_META_BG);
    let err = walk_with_metadata(source_of(image.bytes.clone())).unwrap_err();
    assert!(matches!(err, FsReadError::LoadExt4(_)), "{err:?}");
    let err = walk(source_of(image.bytes)).unwrap_err();
    assert!(matches!(err, FsReadError::LoadExt4(_)), "{err:?}");
}

#[test]
fn ext4_compact_layout_lists_every_directory_and_reads_the_files() {
    let walked = walk_with_metadata(source_of(wide_ext4().bytes)).unwrap();

    assert_eq!(
        sorted_paths(&walked),
        ["pre", "pre/item", "wide", "wide/first", "wide/last"]
    );
    for (path, content) in [
        ("pre/item", ext4_image::WIDE_ITEM_CONTENT),
        ("wide/first", ext4_image::WIDE_FIRST_CONTENT),
        ("wide/last", ext4_image::WIDE_LAST_CONTENT),
    ] {
        assert_eq!(
            find(&walked, path).entry.read(),
            ReadEntry::File {
                content: content.to_vec()
            },
            "content of {path}"
        );
    }
}

#[test]
fn ext4_compact_layout_without_metadata_yields_the_same_entries() {
    let with_metadata = walk_with_metadata(source_of(wide_ext4().bytes)).unwrap();
    let expected: Vec<(String, ReadEntry)> = with_metadata
        .entries
        .iter()
        .map(|walked| (walked.path.clone(), walked.entry.read()))
        .collect();
    assert_eq!(
        read_walk(&walk(source_of(wide_ext4().bytes)).unwrap()),
        expected
    );
}

#[test]
fn ext4_inode_of_the_second_group_has_its_owner_label_and_capabilities() {
    let walked = walk_with_metadata(source_of(wide_ext4().bytes)).unwrap();
    assert_metadata(
        find(&walked, "wide/last"),
        (0o755, CND_UID, CND_GID),
        Some(CND_LABEL),
        cnd_capabilities(),
    );
}

#[test]
fn ext4_inodes_of_the_first_group_have_no_label_in_the_compact_layout() {
    let walked = walk_with_metadata(source_of(wide_ext4().bytes)).unwrap();
    let no_capabilities = CapabilitySet::default();
    assert_metadata(
        &root_entry(&walked),
        (0o755, 0, SHELL_GID),
        None,
        no_capabilities,
    );
    assert_metadata(
        find(&walked, "wide/first"),
        (0o644, 0, SHELL_GID),
        None,
        no_capabilities,
    );
    assert_metadata(
        find(&walked, "pre"),
        (0o755, 0, SHELL_GID),
        None,
        no_capabilities,
    );
}

#[test]
fn erofs_walk_reads_mode_owner_label_and_capabilities() {
    let walked = walk_with_metadata(source_of(synthetic_erofs())).unwrap();

    assert_eq!(sorted_paths(&walked), ["cnd", "link"]);
    let no_capabilities = CapabilitySet::default();
    assert_metadata(
        &root_entry(&walked),
        (0o755, 0, SHELL_GID),
        Some(ROOT_LABEL),
        no_capabilities,
    );
    assert_metadata(
        find(&walked, "cnd"),
        (0o755, 100_000, CND_GID),
        Some(CND_LABEL),
        cnd_capabilities(),
    );
    assert_metadata(
        find(&walked, "link"),
        (0o755, 0, SHELL_GID),
        None,
        no_capabilities,
    );
}

#[test]
fn erofs_walk_reads_content_and_targets_next_to_the_metadata() {
    let walked = walk_with_metadata(source_of(synthetic_erofs())).unwrap();
    assert_eq!(
        find(&walked, "cnd").entry.read(),
        ReadEntry::File {
            content: erofs_image::CND_CONTENT.to_vec()
        }
    );
    assert_eq!(
        find(&walked, "link").entry.read(),
        ReadEntry::Symlink {
            target: erofs_image::LINK_TARGET.to_owned()
        }
    );
}

#[test]
fn erofs_attribute_area_with_only_its_header_is_unsupported() {
    let mut image = synthetic_erofs();
    let icount = erofs_image::inode_at(erofs_image::LINK_NID) + erofs_image::INODE_XATTR_ICOUNT;
    put_u16(&mut image, icount, 1);
    let err = walk_with_metadata(source_of(image.clone())).unwrap_err();
    assert_unsupported(
        &err,
        Format::Erofs,
        UnsupportedLayout::XattrAreaWithoutEntries,
    );
    assert_walk_unaffected(image, synthetic_erofs());
}

#[test]
fn erofs_attribute_with_a_long_prefix_is_unsupported() {
    let mut image = synthetic_erofs();
    image[erofs_image::root_first_entry_at() + erofs_image::XATTR_ENTRY_INDEX] = 0x86;
    let err = walk_with_metadata(source_of(image.clone())).unwrap_err();
    assert_unsupported(&err, Format::Erofs, UnsupportedLayout::XattrLongPrefix);
    assert_walk_unaffected(image, synthetic_erofs());
}

#[test]
fn erofs_attribute_of_another_prefix_is_skipped() {
    let mut image = synthetic_erofs();
    image[erofs_image::root_first_entry_at() + erofs_image::XATTR_ENTRY_INDEX] =
        XATTR_INDEX_TRUSTED;
    let walked = walk_with_metadata(source_of(image)).unwrap();
    assert_metadata(
        &root_entry(&walked),
        (0o755, 0, SHELL_GID),
        None,
        CapabilitySet::default(),
    );
}

#[test]
fn erofs_shared_attribute_count_past_the_area_is_corrupt() {
    let mut image = synthetic_erofs();
    image[erofs_image::cnd_xattr_area_at() + erofs_image::XATTR_SHARED_COUNT] = 200;
    let err = walk_with_metadata(source_of(image)).unwrap_err();
    assert_corrupt(&err, Format::Erofs, Corruption::SharedAttributesPastArea);
}

#[test]
fn erofs_shared_attribute_id_past_the_image_is_corrupt() {
    let mut image = synthetic_erofs();
    let shared_id = erofs_image::cnd_xattr_area_at() + erofs_image::XATTR_HEADER_SIZE;
    put_u32(&mut image, shared_id, u32::MAX);
    let err = walk_with_metadata(source_of(image)).unwrap_err();
    assert_corrupt(&err, Format::Erofs, Corruption::StructureReachesPastEnd);
}

#[test]
fn erofs_label_that_is_not_text_names_the_root() {
    let mut image = synthetic_erofs();
    let value = erofs_image::root_first_entry_at()
        + erofs_image::XATTR_ENTRY_HEADER_SIZE
        + SELINUX_NAME.len();
    image[value] = 0xFF;
    let err = walk_with_metadata(source_of(image)).unwrap_err();
    let FsReadError::Metadata { path, source } = err else {
        panic!("expected a metadata error, got {err:?}");
    };
    assert_eq!(path, "/");
    assert!(matches!(source, MetadataError::SelinuxLabelNotUtf8(_)));
}

#[test]
fn erofs_entry_leading_to_the_root_directory_is_a_loop() {
    let mut image = synthetic_erofs();
    let entry = erofs_image::root_dirent_at(erofs_image::CND_DIRENT);
    put(
        &mut image,
        entry + erofs_image::DIRENT_NID,
        &erofs_image::ROOT_NID.to_le_bytes(),
    );
    image[entry + erofs_image::DIRENT_FILE_TYPE] = erofs_image::FILE_TYPE_DIRECTORY;
    let err = walk_with_metadata(source_of(image)).unwrap_err();
    assert_corrupt(
        &err,
        Format::Erofs,
        Corruption::DirectoryLoop {
            inode: erofs_image::ROOT_NID,
        },
    );
}
