// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use release::{RequiredVariable, Requirement};

use crate::error::BuildFileFault;

const BOARD: &str = "board";

pub(crate) fn read_requirements(text: &str) -> Result<Vec<Requirement>, BuildFileFault> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| read_line(line).ok_or_else(|| BuildFileFault::UnknownLine(line.to_owned())))
        .collect()
}

fn read_line(line: &str) -> Option<Requirement> {
    let (name, values) = line.strip_prefix("require ")?.split_once('=')?;
    let name = match name.trim() {
        BOARD => RequiredVariable::Product.getvar_name(),
        other => other,
    };
    Some(Requirement {
        variable: name.parse().ok()?,
        values: values
            .split('|')
            .map(|value| value.trim().to_owned())
            .collect(),
    })
}
