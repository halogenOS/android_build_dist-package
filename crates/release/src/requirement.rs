// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! What a phone must report before a release installs on it, checked as fastboot checks the
//! lines of android-info.txt (`CheckRequirement` in system/core/fastboot/fastboot.cpp of
//! android-17.0.0_r1, checked 2026-11-26).

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{InvalidText, PhonePartitionName, ProductName, ReleaseParts, TextKind};

const HAS_SLOT: &str = "has-slot";
const PARTITION_TYPE: &str = "partition-type";
const PREFIX_MARK: char = '*';

impl ReleaseParts {
    /// Whether every product requirement that applies to `product` lists it. A release without
    /// such a requirement rejects every product.
    #[must_use]
    pub fn accepts_product(&self, product: &str) -> bool {
        let mut product_requirements = self
            .requirements
            .iter()
            .filter(|requirement| {
                requirement.variable == RequiredVariable::Product && requirement.applies_to(product)
            })
            .peekable();
        product_requirements.peek().is_some()
            && product_requirements.all(|requirement| requirement.accepts(product))
    }

    /// The requirements, other than those on the product, that apply to a phone whose product is
    /// `product`.
    pub fn requirements_on<'a>(
        &'a self,
        product: &'a str,
    ) -> impl Iterator<Item = &'a Requirement> {
        self.requirements.iter().filter(move |requirement| {
            requirement.variable != RequiredVariable::Product && requirement.applies_to(product)
        })
    }
}

/// The model of a phone is the same through every install. Its firmware changes with an
/// update of the stock firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhoneFact {
    /// The model of the phone.
    Model,
    /// The stock firmware on the phone.
    Firmware,
}

/// A variable reported by a phone to fastboot, which a release can require, named as in
/// android-info.txt.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum RequiredVariable {
    /// The product of the phone.
    Product,
    /// The version of the bootloader.
    VersionBootloader,
    /// The version of the baseband firmware.
    VersionBaseband,
    /// The hardware variant of the phone.
    Variant,
    /// Whether the partition has an A and a B slot.
    HasSlot(PhonePartitionName),
    /// The type of the file system on the partition.
    PartitionType(PhonePartitionName),
}

impl RequiredVariable {
    const WITHOUT_PARTITION: [Self; 4] = [
        Self::Product,
        Self::VersionBootloader,
        Self::VersionBaseband,
        Self::Variant,
    ];

    /// The fact of the phone to which the value of this variable belongs.
    #[must_use]
    pub fn identifies(&self) -> PhoneFact {
        match self {
            Self::Product | Self::Variant | Self::HasSlot(_) | Self::PartitionType(_) => {
                PhoneFact::Model
            }
            Self::VersionBootloader | Self::VersionBaseband => PhoneFact::Firmware,
        }
    }

    fn is_limited(&self) -> bool {
        match self {
            Self::Product | Self::VersionBootloader | Self::VersionBaseband => false,
            Self::Variant | Self::HasSlot(_) | Self::PartitionType(_) => true,
        }
    }
}

impl fmt::Display for RequiredVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Product => f.write_str("product"),
            Self::VersionBootloader => f.write_str("version-bootloader"),
            Self::VersionBaseband => f.write_str("version-baseband"),
            Self::Variant => f.write_str("variant"),
            Self::HasSlot(partition) => write!(f, "{HAS_SLOT}:{partition}"),
            Self::PartitionType(partition) => write!(f, "{PARTITION_TYPE}:{partition}"),
        }
    }
}

/// Why a name is not a [`RequiredVariable`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvalidVariable {
    /// The name is none of the variables.
    Unknown(String),
    /// The partition after `has-slot:` or `partition-type:` is not a valid partition name.
    Partition(InvalidText),
}

impl fmt::Display for InvalidVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(name) => {
                write!(f, "{name:?} is not a variable that a release can require")
            }
            Self::Partition(source) => {
                write!(f, "a required variable uses an invalid partition: {source}")
            }
        }
    }
}

impl Error for InvalidVariable {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unknown(_) => None,
            Self::Partition(source) => Some(source),
        }
    }
}

impl FromStr for RequiredVariable {
    type Err = InvalidVariable;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let of_partition = |partition: &str, variable: fn(PhonePartitionName) -> Self| {
            partition
                .parse()
                .map(variable)
                .map_err(InvalidVariable::Partition)
        };
        match name.split_once(':') {
            Some((HAS_SLOT, partition)) => of_partition(partition, Self::HasSlot),
            Some((PARTITION_TYPE, partition)) => of_partition(partition, Self::PartitionType),
            _ => Self::WITHOUT_PARTITION
                .into_iter()
                .find(|variable| variable.to_string() == name)
                .ok_or_else(|| InvalidVariable::Unknown(name.to_owned())),
        }
    }
}

impl TryFrom<String> for RequiredVariable {
    type Error = InvalidVariable;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl From<RequiredVariable> for String {
    fn from(variable: RequiredVariable) -> Self {
        variable.to_string()
    }
}

/// A value written as fastboot reads it: one that ends in `*` is met by every reported value
/// that starts with the text before the `*`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum RequiredValue {
    /// Met only by this value.
    Exact(String),
    /// Met by every value that starts with this text.
    Prefix(String),
}

impl RequiredValue {
    /// Whether `reported`, the value reported by the phone, meets this value.
    #[must_use]
    pub fn matches(&self, reported: &str) -> bool {
        match self {
            Self::Exact(value) => reported == value,
            Self::Prefix(prefix) => reported.starts_with(prefix.as_str()),
        }
    }
}

impl fmt::Display for RequiredValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(value) => f.write_str(value),
            Self::Prefix(prefix) => write!(f, "{prefix}{PREFIX_MARK}"),
        }
    }
}

impl FromStr for RequiredValue {
    type Err = InvalidText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (value, matching): (&str, fn(String) -> Self) = match text.strip_suffix(PREFIX_MARK) {
            Some(prefix) => (prefix, Self::Prefix),
            None => (text, Self::Exact),
        };
        if value.is_empty() {
            return Err(InvalidText {
                kind: TextKind::RequiredValue,
                text: text.to_owned(),
            });
        }
        Ok(matching(value.to_owned()))
    }
}

impl TryFrom<String> for RequiredValue {
    type Error = InvalidText;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<RequiredValue> for String {
    fn from(value: RequiredValue) -> Self {
        value.to_string()
    }
}

/// A variable that must have one of `values`, on every phone, or only on a phone whose product is
/// `for_product`, as a `require-for-product:` line of fastboot.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// The product to which the requirement is limited, or `None` where it applies to every phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_product: Option<ProductName>,
    /// The variable reported by the phone.
    pub variable: RequiredVariable,
    /// The values of which the reported value must meet one.
    pub values: Vec<RequiredValue>,
}

impl Requirement {
    /// Whether `reported` meets one of the values.
    #[must_use]
    pub fn accepts(&self, reported: &str) -> bool {
        self.values.iter().any(|value| value.matches(reported))
    }

    fn applies_to(&self, product: &str) -> bool {
        self.for_product
            .as_ref()
            .is_none_or(|for_product| for_product.as_str() == product)
    }

    pub(crate) fn is_limited(&self) -> bool {
        self.for_product.is_some() || self.variable.is_limited()
    }
}
