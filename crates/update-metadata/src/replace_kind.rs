// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use crate::install_operation::Type;

/// The install operations that write their blocks from their data alone, by how they store that
/// data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplaceKind {
    Replace,
    ReplaceBz,
    ReplaceXz,
}

impl ReplaceKind {
    /// The replace kind of the install operations of type `operation`, `None` for a type that does
    /// not write its blocks from its data alone.
    #[must_use]
    pub fn of(operation: Type) -> Option<Self> {
        match operation {
            Type::Replace => Some(Self::Replace),
            Type::ReplaceBz => Some(Self::ReplaceBz),
            Type::ReplaceXz => Some(Self::ReplaceXz),
            Type::Move
            | Type::Bsdiff
            | Type::SourceCopy
            | Type::SourceBsdiff
            | Type::Zero
            | Type::Discard
            | Type::Puffdiff
            | Type::BrotliBsdiff
            | Type::Zucchini
            | Type::Lz4diffBsdiff
            | Type::Lz4diffPuffdiff
            | Type::ReplaceZstd => None,
        }
    }

    #[must_use]
    pub fn operation_type(self) -> Type {
        match self {
            Self::Replace => Type::Replace,
            Self::ReplaceBz => Type::ReplaceBz,
            Self::ReplaceXz => Type::ReplaceXz,
        }
    }
}
