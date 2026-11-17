// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use byte_io::{Body, SourceError, VecBody, read_all};
use elf_needed::ElfError;
use release::StockFixup;

#[derive(Debug)]
pub enum StockFixupError {
    Read(SourceError),
    Fixup(ElfError),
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
    fixups: &[StockFixup],
) -> Result<Rc<dyn Body>, StockFixupError> {
    if fixups.is_empty() {
        return Ok(stock);
    }
    let file = read_all(&*stock).map_err(StockFixupError::Read)?;
    let fixed = make_stock_fixups(file, fixups).map_err(StockFixupError::Fixup)?;
    Ok(Rc::new(VecBody::new(fixed)))
}

fn make_stock_fixups(elf: Vec<u8>, fixups: &[StockFixup]) -> Result<Vec<u8>, ElfError> {
    fixups.iter().try_fold(elf, |elf, fixup| match fixup {
        StockFixup::ReplaceNeeded { from, to } => {
            elf_needed::replace_needed(&elf, from.as_str(), to.as_str())
        }
        StockFixup::AddNeeded { library } => elf_needed::add_needed(&elf, library.as_str()),
        StockFixup::SetSoname { soname } => elf_needed::set_soname(&elf, soname.as_str()),
    })
}
