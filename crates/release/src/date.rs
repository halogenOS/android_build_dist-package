// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use chrono::format::ParseResult;
use chrono::{NaiveDate, NaiveDateTime};

/// A date or a date and time that is read from and written in a `strftime` format.
pub(crate) trait FormattedTime: Sized {
    fn parse(text: &str, format: &str) -> ParseResult<Self>;

    fn write(&self, format: &str) -> String;
}

impl FormattedTime for NaiveDate {
    fn parse(text: &str, format: &str) -> ParseResult<Self> {
        Self::parse_from_str(text, format)
    }

    fn write(&self, format: &str) -> String {
        self.format(format).to_string()
    }
}

impl FormattedTime for NaiveDateTime {
    fn parse(text: &str, format: &str) -> ParseResult<Self> {
        Self::parse_from_str(text, format)
    }

    fn write(&self, format: &str) -> String {
        self.format(format).to_string()
    }
}

/// The time in `text`, written in `format`, only when `text` is exactly how the time is written in
/// it. `chrono` also reads fields without their leading zeros and years with a sign.
pub(crate) fn read_exactly<T: FormattedTime>(text: &str, format: &str) -> Option<T> {
    T::parse(text, format)
        .ok()
        .filter(|time| time.write(format) == text)
}
