use std::error::Error;
use std::fmt;

use byte_io::SourceError;
use ext4_view::Ext4Error;
use file_meta::{MetadataError, Xattr};
use lamfold::FoldError;

use crate::Format;
use crate::erofs_compressed::PclusterAlgorithm;

/// The first bytes of an image that is neither EROFS nor ext4, at the places of their magic
/// numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownMagic {
    /// The first 4 bytes of the image.
    pub head: Option<[u8; 4]>,
    /// The little-endian `u32` at byte 1024, where EROFS has its magic number.
    pub at_1024: Option<u32>,
    /// The little-endian `u16` at byte 1080, where ext4 has its magic number.
    pub at_1080: Option<u16>,
}

impl fmt::Display for UnknownMagic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown image magic")?;
        if let Some(head) = self.head {
            write!(f, "; head=")?;
            for byte in head {
                write!(f, "{byte:02x}")?;
            }
        }
        if let Some(word) = self.at_1024 {
            write!(f, "; u32@1024={word:#010x}")?;
        }
        if let Some(word) = self.at_1080 {
            write!(f, "; u16@1080={word:#06x}")?;
        }
        Ok(())
    }
}

/// What is wrong with a partition image that breaks its format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Corruption {
    /// A structure extends past the end of the image or of its block.
    StructureReachesPastEnd,
    /// An offset computed from the image overflows.
    OffsetOverflows,
    /// A size in the image does not fit in memory.
    SizeDoesNotFit,
    /// A directory entry leads back to a directory already listed by the walk.
    DirectoryLoop {
        /// The inode number of the directory.
        inode: u64,
    },
    /// The ext4 block size is above 64 KiB.
    BlockSizeTooLarge {
        /// The block size field: the block size is 1024 shifted left by it.
        log_block_size: u32,
    },
    /// A block group of ext4 does not have inodes.
    NoInodesInBlockGroup,
    /// The ext4 inode size is outside 128 bytes up to one block.
    InodeSize {
        /// The inode size.
        size: usize,
    },
    /// The ext4 group descriptor size is below 32 bytes.
    DescriptorSize {
        /// The group descriptor size.
        size: usize,
    },
    /// A directory entry has the inode number 0.
    InodeNumberZero,
    /// An inode number is above the inode count of the image.
    InodeNumberPastCount {
        /// The inode number.
        number: u32,
        /// The inode count.
        count: u32,
    },
    /// The extra size of an ext4 inode is not a multiple of 4 or extends past the inode.
    InodeExtraSize {
        /// The extra size.
        size: usize,
    },
    /// An extended attribute block does not start with its magic number.
    XattrBlockMagic,
    /// A directory entry has a length that does not fit its block.
    DirectoryEntryLength,
    /// An ext4 extent tree is deeper than 5 levels.
    ExtentTreeDepth {
        /// The depth of the tree.
        depth: u16,
    },
    /// A node of an ext4 extent tree has the wrong magic number or the wrong depth.
    ExtentNodeHeader,
    /// An ext4 file stored in its inode is larger than the bytes that its inode stores.
    InlineFileLargerThanInode {
        /// The size of the file.
        size: u64,
    },
    /// The EROFS block size is outside 512 bytes up to 64 KiB.
    BlockSizeBits {
        /// The block size field: the block size is 1 shifted left by it.
        bits: u8,
    },
    /// An EROFS inode lists more shared attributes than fit its attribute area.
    SharedAttributesPastArea,
    /// The physical clusters of a compressed file do not follow each other.
    PclustersNotInOrder,
    /// The physical clusters of a compressed file end before its size.
    PclustersEndBeforeFileSize,
    /// A physical cluster does not decode to the bytes given by its index.
    PclusterDoesNotDecode,
    /// A compressed file is read again after a read of it failed, which the reader does not
    /// continue.
    ReadAfterFailure,
}

impl fmt::Display for Corruption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StructureReachesPastEnd => {
                f.write_str("a structure extends past the end of the image or of its block")
            }
            Self::OffsetOverflows => f.write_str("an offset computed from the image overflows"),
            Self::SizeDoesNotFit => f.write_str("a size in the image does not fit in memory"),
            Self::DirectoryLoop { inode } => write!(
                f,
                "a directory entry leads back to directory {inode}, which was already listed"
            ),
            Self::BlockSizeTooLarge { log_block_size } => {
                write!(f, "block size 1024 << {log_block_size} is above 64 KiB")
            }
            Self::NoInodesInBlockGroup => f.write_str("a block group does not contain any inodes"),
            Self::InodeSize { size } => {
                write!(f, "inode size {size} is outside 128 bytes up to one block")
            }
            Self::DescriptorSize { size } => {
                write!(f, "group descriptor size {size} is below 32 bytes")
            }
            Self::InodeNumberZero => f.write_str("a directory entry has the inode number zero"),
            Self::InodeNumberPastCount { number, count } => {
                write!(f, "inode number {number} is above the inode count {count}")
            }
            Self::InodeExtraSize { size } => write!(
                f,
                "inode extra size {size} is not a multiple of four or extends past the inode"
            ),
            Self::XattrBlockMagic => {
                f.write_str("an attribute block does not start with its magic")
            }
            Self::DirectoryEntryLength => {
                f.write_str("a directory entry has a length that does not fit its block")
            }
            Self::ExtentTreeDepth { depth } => {
                write!(f, "extent tree depth {depth} is above five levels")
            }
            Self::ExtentNodeHeader => {
                f.write_str("an extent tree node has the wrong magic or the wrong depth")
            }
            Self::InlineFileLargerThanInode { size } => write!(
                f,
                "a file stored in its inode has {size} bytes, more than its inode stores"
            ),
            Self::BlockSizeBits { bits } => write!(
                f,
                "block size 1 << {bits} is outside 512 bytes up to 64 KiB"
            ),
            Self::SharedAttributesPastArea => {
                f.write_str("an inode lists more shared attributes than fit in its attribute area")
            }
            Self::PclustersNotInOrder => {
                f.write_str("the pclusters of a compressed file do not follow each other")
            }
            Self::PclustersEndBeforeFileSize => {
                f.write_str("the pclusters of a compressed file end before its size")
            }
            Self::PclusterDoesNotDecode => {
                f.write_str("a pcluster does not decode to the bytes its index gives")
            }
            Self::ReadAfterFailure => f.write_str(
                "a compressed file is read again after reading it failed, and the reader does not continue",
            ),
        }
    }
}

/// A layout allowed by the format and unsupported by this reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsupportedLayout {
    /// A directory is stored inside its inode.
    InlineDataDirectory,
    /// The value of an extended attribute is stored in an inode of its own.
    XattrValueInInode {
        /// The attribute.
        xattr: Xattr,
    },
    /// An extended attribute name starts with a long prefix of EROFS.
    XattrLongPrefix,
    /// An attribute area has a header without entries.
    XattrAreaWithoutEntries,
    /// A compressed file stores data in its inode, in a packed inode or interlaced.
    PclusterTailPacking,
    /// A compact index has logical clusters above 4 KiB or does not use two-byte packing.
    CompactIndexShape,
    /// A compressed file has a physical cluster that is a hole.
    HolePcluster,
    /// A physical cluster is compressed with an algorithm other than LZ4.
    PclusterAlgorithm {
        /// The algorithm.
        algorithm: PclusterAlgorithm,
    },
    /// A file has a data layout other than consecutive blocks, inline data and compressed data.
    DataLayout {
        /// The number of the data layout.
        layout: u16,
    },
    /// An LZ4 physical cluster has more than one block, and the reader fills only clusters of one
    /// block.
    MultiBlockPcluster {
        /// The number of blocks of the cluster.
        blocks: u32,
    },
}

impl fmt::Display for UnsupportedLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InlineDataDirectory => f.write_str("a directory is stored inside its inode"),
            Self::XattrValueInInode { xattr } => {
                write!(f, "the value of {xattr} is stored in an inode of its own")
            }
            Self::XattrLongPrefix => f.write_str("an attribute name starts with a long prefix"),
            Self::XattrAreaWithoutEntries => {
                f.write_str("an attribute area has a header and does not contain an entry")
            }
            Self::PclusterTailPacking => f.write_str(
                "a compressed file stores data in its inode, in a packed inode or interlaced",
            ),
            Self::CompactIndexShape => f.write_str(
                "a compact index has logical clusters above 4 KiB or does not use two-byte packing",
            ),
            Self::HolePcluster => f.write_str("a compressed file has a pcluster that is a hole"),
            Self::PclusterAlgorithm { algorithm } => write!(
                f,
                "a pcluster is compressed with {algorithm}, and only LZ4 is read"
            ),
            Self::DataLayout { layout } => write!(
                f,
                "a file has the data layout {layout}, and only consecutive blocks, inline and compressed data are read"
            ),
            Self::MultiBlockPcluster { blocks } => write!(
                f,
                "an LZ4 pcluster has {blocks} blocks, and the reader fills only pclusters of one block"
            ),
        }
    }
}

/// Why the files of a partition image cannot be read.
#[derive(Debug)]
pub enum FsReadError {
    /// The image is neither EROFS nor ext4.
    UnknownMagic(UnknownMagic),
    /// The bytes of the image cannot be read.
    ReadImage(SourceError),
    /// The ext4 reader cannot open the image.
    LoadExt4(Ext4Error),
    /// The ext4 reader cannot read a file or a directory of the image.
    ReadExt4(Ext4Error),
    /// The EROFS reader cannot open the image.
    OpenErofs(FoldError),
    /// The EROFS reader cannot read a file or a directory of the image.
    WalkErofs(FoldError),
    /// A path component or a symbolic link target, as named, is not UTF-8.
    NonUtf8(&'static str),
    /// A symbolic link does not have a target.
    MissingSymlinkTarget,
    /// The image breaks its format.
    Corrupt {
        /// The format of the image.
        format: Format,
        /// What is wrong.
        kind: Corruption,
    },
    /// The image has a layout unsupported by this reader.
    Unsupported {
        /// The format of the image.
        format: Format,
        /// The layout.
        kind: UnsupportedLayout,
    },
    /// The metadata of a path cannot be read.
    Metadata {
        /// The path.
        path: String,
        /// Why the metadata cannot be read.
        source: MetadataError,
    },
}

impl FsReadError {
    pub(crate) const fn corrupt(format: Format, kind: Corruption) -> Self {
        Self::Corrupt { format, kind }
    }

    pub(crate) const fn unsupported(format: Format, kind: UnsupportedLayout) -> Self {
        Self::Unsupported { format, kind }
    }
}

impl fmt::Display for FsReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMagic(inner) => write!(f, "{inner}"),
            Self::ReadImage(inner) => write!(f, "read image: {inner}"),
            Self::LoadExt4(inner) => write!(f, "load ext4 image: {inner}"),
            Self::ReadExt4(inner) => write!(f, "read ext4 image: {inner}"),
            Self::OpenErofs(inner) => write!(f, "open erofs image: {inner}"),
            Self::WalkErofs(inner) => write!(f, "walk erofs image: {inner}"),
            Self::NonUtf8(what) => write!(f, "invalid UTF-8 in {what}"),
            Self::MissingSymlinkTarget => f.write_str("symlink does not have a target"),
            Self::Corrupt { format, kind } => write!(f, "corrupt {format} image: {kind}"),
            Self::Unsupported { format, kind } => {
                write!(f, "unsupported layout in {format} image: {kind}")
            }
            Self::Metadata { path, source } => write!(f, "metadata of {path}: {source}"),
        }
    }
}

impl Error for FsReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownMagic(inner) => Some(inner),
            Self::LoadExt4(inner) | Self::ReadExt4(inner) => Some(inner),
            Self::OpenErofs(inner) | Self::WalkErofs(inner) => Some(inner),
            Self::ReadImage(inner) => Some(inner),
            Self::Metadata { source, .. } => Some(source),
            Self::NonUtf8(_)
            | Self::MissingSymlinkTarget
            | Self::Corrupt { .. }
            | Self::Unsupported { .. } => None,
        }
    }
}

impl Error for UnknownMagic {}

impl From<SourceError> for FsReadError {
    fn from(value: SourceError) -> Self {
        Self::ReadImage(value)
    }
}

impl From<FsReadError> for SourceError {
    fn from(error: FsReadError) -> Self {
        match error {
            FsReadError::ReadImage(failure) => failure,
            FsReadError::Unsupported { format, .. } => {
                Self::unsupported(&format.to_string(), error)
            }
            other => Self::structure(other),
        }
    }
}
