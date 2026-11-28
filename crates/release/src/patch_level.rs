// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::str::FromStr;

use chrono::NaiveDate;

use crate::date::read_exactly;
use crate::{InvalidText, TextKind};

/// How Android writes a security patch level in `ro.build.version.security_patch`.
const PATCH_LEVEL_FORMAT: &str = "%Y-%m-%d";

/// A security patch level, `YYYY-MM-DD`, as Android writes it in
/// `ro.build.version.security_patch`. Patch levels order by their date.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PatchLevel(NaiveDate);

impl FromStr for PatchLevel {
    type Err = InvalidText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        read_exactly(text, PATCH_LEVEL_FORMAT)
            .map(Self)
            .ok_or_else(|| InvalidText {
                kind: TextKind::PatchLevel,
                text: text.to_owned(),
            })
    }
}

impl fmt::Display for PatchLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.format(PATCH_LEVEL_FORMAT))
    }
}
