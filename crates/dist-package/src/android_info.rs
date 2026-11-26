// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use release::{RequiredVariable, Requirement};

use crate::error::BuildFileFault;

const BOARD: &str = "board";
const REQUIRE: &str = "require ";
const REQUIRE_FOR_PRODUCT: &str = "require-for-product:";

pub(crate) fn read_requirements(text: &str) -> Result<Vec<Requirement>, BuildFileFault> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(read_line)
        .collect()
}

fn read_line(line: &str) -> Result<Requirement, BuildFileFault> {
    let unknown = || BuildFileFault::UnknownLine(line.to_owned());
    let invalid_text = |source| BuildFileFault::InvalidRequirementText {
        line: line.to_owned(),
        source,
    };
    let (for_product, requirement) = match line.strip_prefix(REQUIRE_FOR_PRODUCT) {
        Some(limited) => {
            let (product, requirement) = limited.split_once(' ').ok_or_else(unknown)?;
            (Some(product.parse().map_err(invalid_text)?), requirement)
        }
        None => (None, line.strip_prefix(REQUIRE).ok_or_else(unknown)?),
    };
    let (name, values) = requirement.split_once('=').ok_or_else(unknown)?;
    let variable = match name.trim() {
        BOARD => RequiredVariable::Product,
        other => other
            .parse()
            .map_err(|source| BuildFileFault::InvalidVariable {
                line: line.to_owned(),
                source,
            })?,
    };
    Ok(Requirement {
        for_product,
        variable,
        values: values
            .split('|')
            .map(|value| value.trim().parse())
            .collect::<Result<_, _>>()
            .map_err(invalid_text)?,
    })
}
