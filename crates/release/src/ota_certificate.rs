// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{InvalidText, TextKind};

const CERTIFICATE_LABEL: &str = "CERTIFICATE";

/// The certificate of the key that signs the OTA package, as one PEM document of a certificate
/// (RFC 7468), with the DER bytes encoded by the document.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct OtaCertificate {
    pem: String,
    der: Vec<u8>,
}

impl OtaCertificate {
    /// The PEM text of the certificate.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pem
    }

    /// The DER bytes of the certificate.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }
}

impl FromStr for OtaCertificate {
    type Err = InvalidText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match pem_rfc7468::decode_vec(text.as_bytes()) {
            Ok((CERTIFICATE_LABEL, der)) => Ok(Self {
                pem: text.to_owned(),
                der,
            }),
            Ok(_) | Err(_) => Err(InvalidText {
                kind: TextKind::OtaCertificate,
                text: text.to_owned(),
            }),
        }
    }
}

impl TryFrom<String> for OtaCertificate {
    type Error = InvalidText;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<OtaCertificate> for String {
    fn from(certificate: OtaCertificate) -> Self {
        certificate.pem
    }
}

impl fmt::Display for OtaCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pem)
    }
}
