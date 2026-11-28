// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::rc::Rc;
use std::slice;

use byte_io::{Body, BodyReader, ByteSource, SourceError, clamp_len, read_all, to_len};
use release::{DeltaFault, DeltaPiece, DeltaPieces, Edit};
use sha256::{RunningDigest, Sha256Digest};

pub(crate) struct EditToApply<'a> {
    pub(crate) edit: &'a Edit,
    pub(crate) pieces: EditPieces<'a>,
}

pub(crate) enum EditPieces<'a> {
    Inline(&'a DeltaPieces),
    File(Rc<dyn Body>),
}

/// Why the edit of a fetched file cannot be applied.
#[derive(Debug)]
pub enum DeltaError {
    /// The delta file cannot be read.
    ReadDeltaFile(SourceError),
    /// The delta file is not a delta.
    DeltaFile(serde_json::Error),
    /// The delta does not fit the fetched file.
    Pieces(DeltaFault),
    /// The edited file has another SHA-256 than the release lists.
    ResultDiffers {
        /// The SHA-256 that the release lists.
        listed: Sha256Digest,
        /// The SHA-256 of the edited file.
        found: Sha256Digest,
    },
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadDeltaFile(source) => write!(f, "the delta file cannot be read: {source}"),
            Self::DeltaFile(source) => write!(f, "the delta file is not a delta: {source}"),
            Self::Pieces(source) => write!(f, "the delta file does not fit the file: {source}"),
            Self::ResultDiffers { listed, found } => write!(
                f,
                "the fetched file with the delta applied has the SHA-256 {found}, and the release \
                 lists {listed}"
            ),
        }
    }
}

impl Error for DeltaError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReadDeltaFile(source) => Some(source),
            Self::DeltaFile(source) => Some(source),
            Self::Pieces(source) => Some(source),
            Self::ResultDiffers { .. } => None,
        }
    }
}

pub(crate) fn edited_file(
    fetched: Rc<dyn ByteSource>,
    edit: &EditToApply<'_>,
) -> Result<Rc<dyn Body>, DeltaError> {
    let pieces = match &edit.pieces {
        EditPieces::Inline(pieces) => (*pieces).clone(),
        EditPieces::File(file) => {
            let pieces =
                DeltaPieces::from_json(&read_all(&**file).map_err(DeltaError::ReadDeltaFile)?)
                    .map_err(DeltaError::DeltaFile)?;
            pieces
                .check(fetched.len(), edit.edit.size)
                .map_err(DeltaError::Pieces)?;
            pieces
        }
    };
    Ok(Rc::new(EditedBody {
        fetched,
        pieces,
        size: edit.edit.size,
        sha256: edit.edit.sha256,
    }))
}

struct EditedBody {
    fetched: Rc<dyn ByteSource>,
    pieces: DeltaPieces,
    size: u64,
    sha256: Sha256Digest,
}

impl Body for EditedBody {
    fn len(&self) -> u64 {
        self.size
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(EditedReader {
            body: self,
            pieces: self.pieces.0.iter(),
            rest: PieceRest::Literal(&[]),
            running: Some(RunningDigest::default()),
        }))
    }
}

enum PieceRest<'a> {
    Copy { offset: u64, len: u64 },
    Literal(&'a [u8]),
    Fill { byte: u8, len: u64 },
}

struct EditedReader<'a> {
    body: &'a EditedBody,
    pieces: slice::Iter<'a, DeltaPiece>,
    rest: PieceRest<'a>,
    running: Option<RunningDigest>,
}

impl EditedReader<'_> {
    fn read_piece(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        match &mut self.rest {
            PieceRest::Copy { offset, len } => {
                let read = clamp_len(*len, buf.len());
                self.body.fetched.read_at(*offset, &mut buf[..read])?;
                *offset += to_len(read);
                *len -= to_len(read);
                Ok(read)
            }
            PieceRest::Literal(bytes) => BodyReader::read(bytes, buf),
            PieceRest::Fill { byte, len } => {
                let filled = clamp_len(*len, buf.len());
                buf[..filled].fill(*byte);
                *len -= to_len(filled);
                Ok(filled)
            }
        }
    }

    fn finish(&mut self) -> Result<(), SourceError> {
        let Some(running) = self.running.take() else {
            return Ok(());
        };
        let found = running.finish();
        if found == self.body.sha256 {
            Ok(())
        } else {
            Err(SourceError::structure(DeltaError::ResultDiffers {
                listed: self.body.sha256,
                found,
            }))
        }
    }
}

impl BodyReader for EditedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let read = self.read_piece(buf)?;
            if read > 0 {
                if let Some(running) = &mut self.running {
                    running.update(&buf[..read]);
                }
                return Ok(read);
            }
            self.rest = match self.pieces.next() {
                Some(DeltaPiece::Copy { offset, len }) => PieceRest::Copy {
                    offset: *offset,
                    len: *len,
                },
                Some(DeltaPiece::Literal { bytes }) => PieceRest::Literal(bytes.as_bytes()),
                Some(DeltaPiece::Fill { byte, len }) => PieceRest::Fill {
                    byte: *byte,
                    len: *len,
                },
                None => {
                    self.finish()?;
                    return Ok(0);
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use byte_io::{MemorySource, VecBody};
    use release::{Base64Bytes, Delta};

    use super::*;

    const FETCHED: &[u8] = b"value=1\nkeep this line\n";
    const EDITED: &[u8] = b"value=0\nkeep this line\n";

    fn pieces() -> DeltaPieces {
        DeltaPieces(vec![
            DeltaPiece::Copy { offset: 0, len: 6 },
            DeltaPiece::Literal {
                bytes: Base64Bytes::new(b"0".to_vec()),
            },
            DeltaPiece::Copy { offset: 7, len: 16 },
        ])
    }

    fn edit(pieces: &DeltaPieces, sha256: Sha256Digest) -> Edit {
        let json = pieces.to_json().unwrap();
        Edit {
            delta: Delta::File {
                sha256: Sha256Digest::of(&json),
                size: to_len(json.len()),
            },
            sha256,
            size: to_len(EDITED.len()),
        }
    }

    fn edited(
        pieces: &DeltaPieces,
        sha256: Sha256Digest,
    ) -> Result<Result<Vec<u8>, SourceError>, DeltaError> {
        let edit = edit(pieces, sha256);
        let file: Rc<dyn Body> = Rc::new(VecBody::new(pieces.to_json().unwrap()));
        let body = edited_file(
            Rc::new(MemorySource::new(FETCHED.to_vec())),
            &EditToApply {
                edit: &edit,
                pieces: EditPieces::File(file),
            },
        )?;
        Ok(read_all(&*body))
    }

    #[test]
    fn a_delta_file_makes_our_copy_of_the_fetched_file() {
        assert_eq!(
            edited(&pieces(), Sha256Digest::of(EDITED))
                .unwrap()
                .unwrap(),
            EDITED
        );
    }

    #[test]
    fn a_fill_makes_its_byte_repeated() {
        let mut pieces = pieces();
        pieces.0[1] = DeltaPiece::Fill { byte: b'0', len: 1 };
        assert_eq!(
            edited(&pieces, Sha256Digest::of(EDITED)).unwrap().unwrap(),
            EDITED
        );
    }

    #[test]
    fn a_copy_past_the_end_of_the_fetched_file_is_refused() {
        let mut pieces = pieces();
        pieces.0[2] = DeltaPiece::Copy { offset: 8, len: 16 };
        let refused = edited(&pieces, Sha256Digest::of(EDITED)).err();
        assert!(
            matches!(
                refused,
                Some(DeltaError::Pieces(DeltaFault::CopyOutsideFetched {
                    offset: 8,
                    len: 16,
                    fetched_size: 23,
                }))
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn our_copy_of_another_digest_fails_at_its_end() {
        let refused = edited(&pieces(), Sha256Digest::of(FETCHED)).unwrap().err();
        let Some(SourceError::Structure { source }) = refused else {
            panic!("{refused:?}");
        };
        assert!(matches!(
            source
                .get_ref()
                .and_then(|error| error.downcast_ref::<DeltaError>()),
            Some(DeltaError::ResultDiffers { .. })
        ));
    }
}
