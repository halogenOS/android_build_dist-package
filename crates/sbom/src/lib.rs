// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Writes an SPDX 2.3 SBOM of the repositories of a source tree managed by repo, each at the
//! commit checked out in it.

#![forbid(unsafe_code)]

mod error;
mod repo_manifest;
mod repository_sbom;
mod spdx;

pub use error::SbomError;
pub use repo_manifest::{ManifestListing, RepoManifest};
pub use repository_sbom::{DocumentCreation, RepositorySbom};
pub use spdx::{Created, CreatedOutsideSpdxYears};
