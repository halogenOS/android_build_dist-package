// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The parts of an SPDX 2.3 document that the SBOM uses, as
//! <https://spdx.github.io/spdx-spec/v2.3/> defines them (checked 2026-11-24).

use std::error::Error;
use std::fmt;

use git_commit::GitCommit;
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use uuid::Uuid;

const ID_PREFIX: &str = "SPDXRef-";

const DOCUMENT_ID_NAME: &str = "DOCUMENT";

/// Section 6.5: the namespace is a unique address, written as a base address followed by the
/// document name and a UUID, as in the example of the section.
const NAMESPACE_BASE: &str = "https://spdx.org/spdxdocs/";

/// Section 6.9: `YYYY-MM-DDThh:mm:ssZ` in UTC, so the year has four digits.
const CREATED_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

const SCHEME_END: &str = "://";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Document {
    pub spdx_version: SpdxVersion,
    pub data_license: DataLicense,
    #[serde(rename = "SPDXID")]
    pub id: SpdxId,
    pub name: String,
    #[serde(rename = "documentNamespace")]
    pub namespace: DocumentNamespace,
    pub creation_info: CreationInfo,
    pub packages: Vec<Package>,
    pub relationships: Vec<Relationship>,
}

#[derive(Debug, Serialize)]
pub(crate) enum SpdxVersion {
    #[serde(rename = "SPDX-2.3")]
    V2_3,
}

/// Section 6.2: the data of every SPDX document is under CC0-1.0.
#[derive(Debug, Serialize)]
pub(crate) enum DataLicense {
    #[serde(rename = "CC0-1.0")]
    Cc0,
}

#[derive(Debug, Serialize)]
#[serde(transparent)]
pub(crate) struct DocumentNamespace(String);

impl DocumentNamespace {
    pub fn derive_from_name(name: &str) -> Self {
        let address = format!("{NAMESPACE_BASE}{name}");
        let uuid = Uuid::new_v5(&Uuid::NAMESPACE_URL, address.as_bytes());
        Self(format!("{address}-{uuid}"))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct CreationInfo {
    pub created: Created,
    pub creators: Vec<Creator>,
}

/// Section 6.9, the time the document was created, in the years 0 to 9999 that its format writes.
#[derive(Clone, Copy, Debug)]
pub struct Created(Timestamp);

impl Created {
    /// # Errors
    ///
    /// Fails when the time lies outside the years 0 to 9999.
    pub fn from_unix_seconds(seconds: i64) -> Result<Self, CreatedOutsideSpdxYears> {
        Timestamp::from_second(seconds)
            .ok()
            .filter(|time| TimeZone::UTC.to_datetime(*time).year() >= 0)
            .map(Self)
            .ok_or(CreatedOutsideSpdxYears { seconds })
    }
}

impl Serialize for Created {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0.strftime(CREATED_FORMAT))
    }
}

/// A time that lies outside the years 0 to 9999 written by SPDX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreatedOutsideSpdxYears {
    /// The time in seconds after 1970.
    pub seconds: i64,
}

impl fmt::Display for CreatedOutsideSpdxYears {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the time {} seconds after 1970 lies outside the years 0 to 9999 that SPDX writes",
            self.seconds
        )
    }
}

impl Error for CreatedOutsideSpdxYears {}

/// Section 6.8, a creator of the document.
#[derive(Debug)]
pub(crate) enum Creator {
    Tool(String),
}

impl fmt::Display for Creator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tool(name) => write!(f, "Tool: {name}"),
        }
    }
}

impl Serialize for Creator {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Sections 6.3 and 7.2: `SPDXRef-` followed by letters, digits, `.` and `-`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub(crate) struct SpdxId(String);

impl SpdxId {
    pub fn document() -> Self {
        Self(format!("{ID_PREFIX}{DOCUMENT_ID_NAME}"))
    }

    /// Writes `/` as `-`, leaves letters and digits as they are, and writes every other byte as `.`
    /// and two hexadecimal digits, so that two paths never get the same identifier.
    pub fn from_path(path: &str) -> Self {
        let escaped: String = path
            .bytes()
            .map(|byte| match byte {
                b'/' => "-".to_owned(),
                _ if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
                _ => format!(".{byte:02X}"),
            })
            .collect();
        Self(format!("{ID_PREFIX}{escaped}"))
    }
}

impl fmt::Display for SpdxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Package {
    #[serde(rename = "SPDXID")]
    pub id: SpdxId,
    pub name: String,
    pub version_info: GitCommit,
    pub download_location: DownloadLocation,
    pub files_analyzed: FilesNotAnalyzed,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub external_refs: Vec<ExternalRef>,
}

/// Section 7.21, a reference from a package to information outside the document. The category
/// `OTHER` takes a type named by the creator of the document, and a locator without spaces
/// (section F.5).
#[derive(Debug)]
pub(crate) enum ExternalRef {
    /// The package is a repository that only the local manifests of repo place.
    LocalManifest,
}

impl Serialize for ExternalRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (category, kind, locator) = match self {
            Self::LocalManifest => ("OTHER", "repo-local-manifest", ".repo/local_manifests"),
        };
        let mut reference = serializer.serialize_struct("ExternalRef", 3)?;
        reference.serialize_field("referenceCategory", category)?;
        reference.serialize_field("referenceType", kind)?;
        reference.serialize_field("referenceLocator", locator)?;
        reference.end()
    }
}

/// Section 7.8: analyzed files would require the verification code of every file of the package.
#[derive(Debug)]
pub(crate) struct FilesNotAnalyzed;

impl Serialize for FilesNotAnalyzed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(false)
    }
}

/// Section 7.7, where the package can be downloaded.
#[derive(Debug)]
pub(crate) enum DownloadLocation {
    GitCommit {
        address: GitAddress,
        commit: GitCommit,
    },
}

impl fmt::Display for DownloadLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitCommit { address, commit } => write!(f, "git+{address}@{commit}"),
        }
    }
}

impl Serialize for DownloadLocation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Section 7.7, the transports listed by SPDX for git.
#[derive(Clone, Copy, Debug)]
pub(crate) enum GitTransport {
    Git,
    Https,
    Http,
    Ssh,
}

impl GitTransport {
    fn from_scheme(scheme: &str) -> Option<Self> {
        [Self::Git, Self::Https, Self::Http, Self::Ssh]
            .into_iter()
            .find(|transport| transport.scheme() == scheme)
    }

    fn scheme(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Https => "https",
            Self::Http => "http",
            Self::Ssh => "ssh",
        }
    }
}

#[derive(Debug)]
pub(crate) struct GitAddress {
    transport: GitTransport,
    host_and_path: String,
}

impl GitAddress {
    pub fn parse(address: &str) -> Option<Self> {
        let (scheme, host_and_path) = address.split_once(SCHEME_END)?;
        Some(Self {
            transport: GitTransport::from_scheme(scheme)?,
            host_and_path: host_and_path.trim_end_matches('/').to_owned(),
        })
    }

    pub fn join(&self, name: &str) -> Self {
        Self {
            transport: self.transport,
            host_and_path: format!("{}/{name}", self.host_and_path),
        }
    }
}

impl fmt::Display for GitAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{SCHEME_END}{}",
            self.transport.scheme(),
            self.host_and_path
        )
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Relationship {
    pub spdx_element_id: SpdxId,
    #[serde(rename = "relationshipType")]
    pub kind: RelationshipType,
    pub related_spdx_element: SpdxId,
}

/// Section 11.1, the relationships that the SBOM uses.
#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum RelationshipType {
    Describes,
}
