// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The command that writes the dist packages installed by the installer page.

#![forbid(unsafe_code)]

mod android_info;
mod args;
mod build_comparison;
mod dist_command;
mod dist_folder;
mod error;
mod fastboot_info;
mod files;
mod image_contents;
mod image_file_fault;
mod ota_package_read;
mod partition_check;
mod raw_image;
mod repository_sbom;
mod signed_package;
mod target_files;
#[cfg(test)]
mod temp_folder;
mod uncompressed_payload;
mod unfree_files;
mod written_bytes;

use std::process::ExitCode;

use clap::Parser;
use failure_text::join_cause_and_next_step;

use crate::args::{Cli, Command};

fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Dist(args) => {
            dist_command::write_dist_package(&args).map(|folder| println!("{}", folder.display()))
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", join_cause_and_next_step(&error, error.next_step()));
            ExitCode::FAILURE
        }
    }
}
