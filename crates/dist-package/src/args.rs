// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use release::ReleaseName;

#[derive(Debug, Parser)]
#[command(
    name = "dist-package",
    about = "Writes the dist packages installed by the page."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[command(about = "Write the dist package of a signed build into a folder")]
    Dist(DistArgs),
}

#[derive(Debug, Args)]
pub(crate) struct DistArgs {
    #[arg(long, help = "The target-files directory of the signing run")]
    pub target_files: PathBuf,
    #[arg(long, help = "The OTA package signed by the same signing run")]
    pub ota_package: PathBuf,
    #[arg(
        long,
        help = "The OTA package signed by the same signing run with \
                --disable_replace_compression, whose payload contains the bytes of the images as \
                they are"
    )]
    pub uncompressed_ota_package: PathBuf,
    #[arg(
        long,
        help = "`unfree-files.json` of the build, which lists every unfree file with its public \
                source. Its `tree` paths are read from the current directory, the top of the source \
                tree"
    )]
    pub unfree_files: PathBuf,
    #[arg(
        long,
        help = "`stock-file-spans.json` of the build, which lists where each stock file of an image \
                archive lies in its stock image. Without it, the release lists no spans"
    )]
    pub stock_file_spans: Option<PathBuf>,
    #[arg(long, help = "The codename of the device")]
    pub device: ReleaseName,
    #[arg(
        long,
        help = "The folder that contains the folder of the dist package, which is named after the \
                release name of the build"
    )]
    pub output_parent: PathBuf,
}
