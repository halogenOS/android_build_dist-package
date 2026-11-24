use std::error::Error;
use std::fmt;

use byte_io::SourceError;
use ext4_view::Ext4Error;
use file_meta::{MetadataError, Xattr};
use lamfold::FoldError;

use crate::Format;
use crate::erofs_compressed::PclusterAlgorithm;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownMagic {
    pub head: Option<[u8; 4]>,
    pub at_1024: Option<u32>,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Corruption {
    StructureReachesPastEnd,
    OffsetOverflows,
    SizeDoesNotFit,
    DirectoryLoop { inode: u64 },
    BlockSizeTooLarge { log_block_size: u32 },
    NoInodesInBlockGroup,
    InodeSize { size: usize },
    DescriptorSize { size: usize },
    InodeNumberZero,
    InodeNumberPastCount { number: u32, count: u32 },
    InodeExtraSize { size: usize },
    XattrBlockMagic,
    DirectoryEntryLength,
    ExtentTreeDepth { depth: u16 },
    ExtentNodeHeader,
    BlockSizeBits { bits: u8 },
    SharedAttributesPastArea,
    PclustersNotInOrder,
    PclustersEndBeforeFileSize,
    PclusterDoesNotDecode,
    ReadAfterFailure,
}

impl fmt::Display for Corruption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StructureReachesPastEnd => {
                f.write_str("a structure reaches past the end of the image or of its block")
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
            Self::NoInodesInBlockGroup => f.write_str("a block group has no inodes"),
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
                "inode extra size {size} is not a multiple of four or reaches past the inode"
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
                "a compressed file is read again after a read of it failed, and the reader does not continue",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsupportedLayout {
    InlineDataDirectory,
    XattrValueInInode { xattr: Xattr },
    XattrLongPrefix,
    XattrAreaWithoutEntries,
    PclusterTailPacking,
    CompactIndexShape,
    HolePcluster,
    PclusterAlgorithm { algorithm: PclusterAlgorithm },
    DataLayout { layout: u16 },
    FileWithoutExtents,
    MultiBlockPcluster { blocks: u32 },
    ChunkFormat { format: u16 },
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
                f.write_str("an attribute area has a header and no entry")
            }
            Self::PclusterTailPacking => f.write_str(
                "a compressed file stores data in its inode, in a packed inode or interlaced",
            ),
            Self::CompactIndexShape => f.write_str(
                "a compact index has logical clusters above 4 KiB or no two-byte packing",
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
            Self::FileWithoutExtents => {
                f.write_str("a file stores its data without an extent tree")
            }
            Self::MultiBlockPcluster { blocks } => write!(
                f,
                "an LZ4 pcluster takes {blocks} blocks, and only pclusters of one block are filled"
            ),
            Self::ChunkFormat { format } => write!(
                f,
                "a chunk-based file has the chunk format {format:#06x}, and only chunks located by block addresses are read"
            ),
        }
    }
}

#[derive(Debug)]
pub enum FsReadError {
    UnknownMagic(UnknownMagic),
    ReadImage(SourceError),
    LoadExt4(Ext4Error),
    ReadExt4(Ext4Error),
    OpenErofs(FoldError),
    WalkErofs(FoldError),
    NonUtf8(&'static str),
    MissingSymlinkTarget,
    Corrupt {
        format: Format,
        kind: Corruption,
    },
    Unsupported {
        format: Format,
        kind: UnsupportedLayout,
    },
    Metadata {
        path: String,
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
            Self::MissingSymlinkTarget => f.write_str("symlink has no target"),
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
