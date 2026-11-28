// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const MAX_NAME_LEN: usize = 255;

const HTTPS_SCHEME: &str = "https://";

/// The kind of text read by a release into a type of its own, with the rule for the text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextKind {
    /// A [`PartitionName`](crate::PartitionName).
    PartitionName,
    /// A [`ImagePath`](crate::ImagePath).
    ImagePath,
    /// A [`RepositoryPath`](crate::RepositoryPath).
    RepositoryPath,
    /// A [`ReleaseName`](crate::ReleaseName).
    ReleaseName,
    /// A [`RepositoryName`](crate::RepositoryName).
    RepositoryName,
    /// A [`StockPackageName`](crate::StockPackageName).
    StockPackageName,
    /// A [`StockPackageAddress`](crate::StockPackageAddress).
    StockPackageAddress,
    /// A [`PropertyValue`](crate::PropertyValue).
    PropertyValue,
    /// A [`SuperGroupName`](crate::SuperGroupName).
    SuperGroupName,
    /// A [`OtaCertificate`](crate::OtaCertificate).
    OtaCertificate,
    /// A [`PhonePartitionName`](crate::PhonePartitionName).
    PhonePartitionName,
    /// A [`ProductName`](crate::ProductName).
    ProductName,
    /// A [`RequiredValue`](crate::RequiredValue).
    RequiredValue,
    /// A [`ReleaseTag`](crate::ReleaseTag).
    ReleaseTag,
    /// A [`BuildKind`](crate::BuildKind).
    BuildKind,
    /// A [`PatchLevel`](crate::PatchLevel).
    PatchLevel,
}

impl TextKind {
    fn rule(self) -> &'static str {
        match self {
            Self::PartitionName => "be lowercase letters, digits and underscores",
            Self::ImagePath | Self::RepositoryPath => {
                "be names of at most 255 bytes joined by slashes, without a leading or \
                 trailing slash, without . or .. and without control characters"
            }
            Self::ReleaseName | Self::StockPackageName => {
                "be letters, digits and the characters . _ + @ -, and not . or .."
            }
            Self::RepositoryName => {
                "be ORGANIZATION/NAME, each of letters, digits and the characters . _ -, \
                 and not . or .."
            }
            Self::StockPackageAddress => {
                "start with https:// and a host of labels of letters, digits and - joined by \
                 dots, none starting with xn-- and the last starting with a letter, contain no \
                 spaces or control characters, and end its path in a file name"
            }
            Self::PropertyValue => "not be empty and not contain control characters",
            Self::SuperGroupName | Self::ProductName => {
                "not be empty and not contain spaces or control characters"
            }
            Self::PhonePartitionName => {
                "not be empty and not contain colons, spaces or control characters"
            }
            Self::RequiredValue => "not be empty, and not be * alone",
            Self::OtaCertificate => "be one PEM document of a certificate, as RFC 7468 writes it",
            Self::ReleaseTag => {
                "be yyyyMMdd.HHmm.<build number>-<kind>, with a valid date and time, a build number \
                 without leading zeros and a kind of tb, rcb or rb"
            }
            Self::BuildKind => "be tb, rcb or rb",
            Self::PatchLevel => "be YYYY-MM-DD, with a valid date",
        }
    }
}

impl fmt::Display for TextKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PartitionName => "partition name",
            Self::ImagePath => "path in an image",
            Self::RepositoryPath => "path in a repository",
            Self::ReleaseName => "device or build name",
            Self::RepositoryName => "repository name",
            Self::StockPackageName => "file name of a stock package",
            Self::StockPackageAddress => "address of a stock package",
            Self::PropertyValue => "build property value",
            Self::SuperGroupName => "group name of the super partition",
            Self::OtaCertificate => "certificate of the OTA key",
            Self::PhonePartitionName => "partition name on the phone",
            Self::ProductName => "product name",
            Self::RequiredValue => "required value",
            Self::ReleaseTag => "release tag",
            Self::BuildKind => "build kind",
            Self::PatchLevel => "security patch level",
        })
    }
}

/// Text read as a kind of text whose rule it does not follow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidText {
    /// The kind of text expected.
    pub kind: TextKind,
    /// The text.
    pub text: String,
}

impl fmt::Display for InvalidText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a {}: it must {}",
            self.text,
            self.kind,
            self.kind.rule()
        )
    }
}

impl Error for InvalidText {}

macro_rules! name_type {
    ($(#[$doc:meta])* $name:ident, $is_valid:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
        #[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = InvalidText;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let is_valid: fn(&str) -> bool = $is_valid;
                if is_valid(text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(InvalidText {
                        kind: TextKind::$name,
                        text: text.to_owned(),
                    })
                }
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidText;

            fn try_from(text: String) -> Result<Self, Self::Error> {
                text.parse()
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

name_type!(
    /// The name of a partition in a release, without a slot suffix: lowercase letters, digits
    /// and underscores.
    PartitionName,
    |text| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    }
);

name_type!(
    /// The path of a file in a partition image, from its root and without a leading slash.
    ImagePath,
    is_relative_path
);

name_type!(
    /// The path of a file in a git repository, from its root and without a leading slash.
    RepositoryPath,
    is_relative_path
);

name_type!(
    /// The name of the device or of the build of a release: letters, digits and `. _ + @ -`.
    ReleaseName,
    is_file_name
);

name_type!(
    /// The name of a git repository on its host, as `ORGANIZATION/NAME`.
    RepositoryName,
    |text| {
        text.split_once('/').is_some_and(|(organization, name)| {
            is_plain_name(organization, b"._-") && is_plain_name(name, b"._-")
        })
    }
);

name_type!(
    /// The file name of a stock OTA package.
    StockPackageName,
    is_file_name
);

name_type!(
    /// The HTTPS address of a stock OTA package, whose path ends in its file name.
    StockPackageAddress,
    |text| {
        !text.contains(|c: char| c.is_whitespace() || c.is_control())
            && host_and_path(text)
                .is_some_and(|(host, path)| is_dns_host(host) && is_file_name(last_segment(path)))
    }
);

impl StockPackageAddress {
    /// The file name at the end of the path of the address.
    #[must_use]
    pub fn file_name(&self) -> StockPackageName {
        let (_host, path) = host_and_path(&self.0).unwrap_or_default();
        StockPackageName(last_segment(path).to_owned())
    }

    /// The host of the address.
    #[must_use]
    pub fn host(&self) -> &str {
        host_and_path(&self.0).unwrap_or_default().0
    }
}

fn host_and_path(address: &str) -> Option<(&str, &str)> {
    let (host, path) = address.strip_prefix(HTTPS_SCHEME)?.split_once('/')?;
    Some((host, path.split(['?', '#']).next()?))
}

fn last_segment(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

name_type!(
    /// The value of a build property, not empty and without control characters.
    PropertyValue,
    |text| !text.is_empty()
        && !text.contains(char::is_control)
);

name_type!(
    /// The name of a group of the super partition.
    SuperGroupName,
    is_one_word
);

name_type!(
    /// The name of a partition as the phone reports it, without colons.
    PhonePartitionName,
    |text| is_one_word(text)
        && !text.contains(':')
);

name_type!(
    /// The product name of a phone, as its bootloader reports it.
    ProductName,
    is_one_word
);

impl ImagePath {
    /// The path of the directory that contains the file, none for a file in the root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('/')
            .map(|(parent, _name)| Self(parent.to_owned()))
    }
}

impl RepositoryPath {
    /// The names of the path from the root on.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

fn is_dns_host(host: &str) -> bool {
    let is_punycode = |label: &str| {
        label
            .get(..4)
            .is_some_and(|start| start.eq_ignore_ascii_case("xn--"))
    };
    host.rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_alphabetic()))
        && host
            .split('.')
            .all(|label| is_plain_name(label, b"-") && !is_punycode(label))
}

fn is_one_word(text: &str) -> bool {
    !text.is_empty() && !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

fn is_relative_path(text: &str) -> bool {
    !text.contains(char::is_control)
        && text
            .split('/')
            .all(|name| !matches!(name, "" | "." | "..") && name.len() <= MAX_NAME_LEN)
}

fn is_file_name(text: &str) -> bool {
    is_plain_name(text, b"._+@-")
}

fn is_plain_name(text: &str, extra: &[u8]) -> bool {
    !matches!(text, "" | "." | "..")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}
