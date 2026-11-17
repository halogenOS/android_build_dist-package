use std::collections::HashSet;

use file_meta::{Metadata, Xattr};

use crate::Format;
use crate::error::{Corruption, FsReadError};

pub(crate) struct RawInode {
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) xattrs: Vec<(Xattr, Vec<u8>)>,
}

impl RawInode {
    pub(crate) fn metadata(&self, path: &str) -> Result<Metadata, FsReadError> {
        let xattrs = self
            .xattrs
            .iter()
            .map(|(xattr, value)| (*xattr, value.as_slice()));
        Metadata::from_inode(self.mode, self.uid, self.gid, xattrs).map_err(|source| {
            FsReadError::Metadata {
                path: path.to_owned(),
                source,
            }
        })
    }
}

pub(crate) struct NoMetadata;

pub(crate) struct VisitedDirectories {
    format: Format,
    entered: HashSet<u64>,
}

impl VisitedDirectories {
    pub(crate) fn new(format: Format) -> Self {
        Self {
            format,
            entered: HashSet::new(),
        }
    }

    pub(crate) fn enter(&mut self, inode: u64) -> Result<(), FsReadError> {
        if self.entered.insert(inode) {
            Ok(())
        } else {
            Err(FsReadError::Corrupt {
                format: self.format,
                kind: Corruption::DirectoryLoop { inode },
            })
        }
    }
}

pub(crate) fn join_relative(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}
