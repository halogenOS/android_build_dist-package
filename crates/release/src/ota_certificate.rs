// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::{InvalidText, TextKind};

/// The lines around the Base64 text of a certificate in a PEM document (RFC 7468, section 5.1,
/// <https://www.rfc-editor.org/rfc/rfc7468#section-5.1>, checked on 2026-11-28).
const BEGIN_LINE: &str = "-----BEGIN CERTIFICATE-----";
const END_LINE: &str = "-----END CERTIFICATE-----";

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
        der_of_pem(text)
            .map(|der| Self {
                pem: text.to_owned(),
                der,
            })
            .ok_or_else(|| InvalidText {
                kind: TextKind::OtaCertificate,
                text: text.to_owned(),
            })
    }
}

/// The DER bytes of a PEM document of one certificate: the begin line, the lines of the Base64
/// text and the end line, ended by LF or CRLF.
fn der_of_pem(text: &str) -> Option<Vec<u8>> {
    let mut lines = text.lines();
    let (Some(BEGIN_LINE), Some(END_LINE)) = (lines.next(), lines.next_back()) else {
        return None;
    };
    STANDARD.decode(lines.collect::<String>()).ok()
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
