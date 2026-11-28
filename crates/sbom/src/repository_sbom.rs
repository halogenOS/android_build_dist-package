// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;

use crate::repo_manifest::Repository;
use crate::spdx::{
    Created, CreationInfo, Creator, DataLicense, Document, DocumentNamespace, DownloadLocation,
    ExternalRef, FilesNotAnalyzed, Package, Relationship, RelationshipType, SpdxId, SpdxVersion,
};
use crate::{RepoManifest, SbomError};

/// What an SBOM describes, and when and by which tool it was created.
pub struct DocumentCreation<'a> {
    /// The name of what the document describes, such as the release name of a build.
    pub described_name: &'a str,
    /// When the document was created.
    pub created: Created,
    /// The name of the tool that created the document.
    pub creator_tool: &'a str,
}

/// An SPDX 2.3 document with one package per repository of a source tree, at the commit checked
/// out in it. A package that only the local manifests place has `ExternalRef::LocalManifest`.
pub struct RepositorySbom(Document);

impl RepositorySbom {
    /// The SBOM of the repositories of `manifest`, which marks each one missing from
    /// `main_manifest` as placed by the local manifests.
    ///
    /// # Errors
    ///
    /// Fails when a project of either manifest does not have a remote declared by the manifest, or
    /// when the fetch address of its remote does not use a git transport listed by SPDX.
    pub fn new(
        manifest: &RepoManifest,
        main_manifest: &RepoManifest,
        creation: &DocumentCreation<'_>,
    ) -> Result<Self, SbomError> {
        let main_manifest_paths: BTreeSet<String> = main_manifest
            .repositories()?
            .into_iter()
            .map(|repository| repository.path)
            .collect();
        let packages: Vec<Package> = manifest
            .repositories()?
            .into_iter()
            .map(|repository| {
                let in_main_manifest = main_manifest_paths.contains(&repository.path);
                repository_package(repository, in_main_manifest)
            })
            .collect();
        let document_id = SpdxId::document();
        let relationships = packages
            .iter()
            .map(|package| Relationship {
                spdx_element_id: document_id.clone(),
                kind: RelationshipType::Describes,
                related_spdx_element: package.id.clone(),
            })
            .collect();
        Ok(Self(Document {
            spdx_version: SpdxVersion::V2_3,
            data_license: DataLicense::Cc0,
            id: document_id,
            name: creation.described_name.to_owned(),
            namespace: DocumentNamespace::derive_from_name(creation.described_name),
            creation_info: CreationInfo {
                created: creation.created,
                creators: vec![Creator::Tool(creation.creator_tool.to_owned())],
            },
            packages,
            relationships,
        }))
    }

    /// # Errors
    ///
    /// Fails when serde cannot write the document.
    pub fn to_json(&self) -> Result<String, SbomError> {
        serde_json::to_string_pretty(&self.0).map_err(SbomError::WriteDocument)
    }
}

fn repository_package(repository: Repository, in_main_manifest: bool) -> Package {
    Package {
        external_refs: if in_main_manifest {
            Vec::new()
        } else {
            vec![ExternalRef::LocalManifest]
        },
        id: SpdxId::from_path(&repository.path),
        name: repository.path,
        version_info: repository.commit.clone(),
        download_location: DownloadLocation::GitCommit {
            address: repository.address,
            commit: repository.commit,
        },
        files_analyzed: FilesNotAnalyzed,
    }
}
