// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use blob_fixups::{Fixup, FixupError, make_fixups};
use byte_io::{Body, SourceError, VecBody, read_all};

/// Why the fixups of a stock file cannot be made.
#[derive(Debug)]
pub enum StockFixupError {
    /// The stock file cannot be read.
    Read(SourceError),
    /// A fixup cannot be made on the stock file.
    Fixup(FixupError),
}

impl fmt::Display for StockFixupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the stock file cannot be read: {source}"),
            Self::Fixup(source) => write!(f, "a fixup cannot be made on the stock file: {source}"),
        }
    }
}

impl Error for StockFixupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Fixup(source) => Some(source),
        }
    }
}

pub(crate) fn fixed_stock_file(
    stock: Rc<dyn Body>,
    fixups: &[Fixup],
) -> Result<Rc<dyn Body>, StockFixupError> {
    if fixups.is_empty() {
        return Ok(stock);
    }
    let file = read_all(&*stock).map_err(StockFixupError::Read)?;
    let fixed = make_fixups(file, fixups).map_err(StockFixupError::Fixup)?;
    Ok(Rc::new(VecBody::new(fixed)))
}
