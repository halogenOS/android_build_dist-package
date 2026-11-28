// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::str::FromStr;

use release::{FlashSlot, PartitionName};

use crate::error::BuildFileFault;

const FORMAT_VERSION: &str = "1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InstallCommand {
    Flash {
        partition: PartitionName,
        slot: FlashSlot,
    },
    RebootFastboot,
    UpdateSuper,
    Erase {
        partition: PartitionName,
        if_wipe: bool,
    },
}

pub(crate) fn read_install_commands(text: &str) -> Result<Vec<InstallCommand>, BuildFileFault> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| read_line(line).transpose())
        .collect()
}

fn read_line(line: &str) -> Result<Option<InstallCommand>, BuildFileFault> {
    let partition = |name: &str| PartitionName::from_str(name).map_err(BuildFileFault::InvalidText);
    let words: Vec<&str> = line.split_whitespace().collect();
    Ok(Some(match words.as_slice() {
        ["version", FORMAT_VERSION] => return Ok(None),
        ["flash", name] | ["flash", "--apply-vbmeta", name] => InstallCommand::Flash {
            partition: partition(name)?,
            slot: FlashSlot::Current,
        },
        ["flash", "--slot-other", name] => InstallCommand::Flash {
            partition: partition(name)?,
            slot: FlashSlot::Other,
        },
        ["reboot", "fastboot"] => InstallCommand::RebootFastboot,
        ["update-super"] => InstallCommand::UpdateSuper,
        ["erase", name] => InstallCommand::Erase {
            partition: partition(name)?,
            if_wipe: false,
        },
        ["if-wipe", "erase", name] => InstallCommand::Erase {
            partition: partition(name)?,
            if_wipe: true,
        },
        _ => return Err(BuildFileFault::UnknownLine(line.to_owned())),
    }))
}
