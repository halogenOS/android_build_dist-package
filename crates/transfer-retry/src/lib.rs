// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only
//! Sets whether a failed transfer gets another try, and how long to wait before it.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::time::{Duration, SystemTime};

use http::StatusCode;
use http::header::{HeaderMap, HeaderName, RETRY_AFTER};

/// The longest pause before the first retry: one second, so that a person who watches a transfer
/// sees it go on soon after a passing fault such as a dropped connection.
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// The longest pause before any retry: one minute, the pause that GitHub asks for after a refusal
/// over a rate limit ([`RATE_LIMIT_PAUSE`]), so that a client never waits longer for a passing fault
/// of a host than for its rate limit.
const LONGEST_PAUSE: Duration = Duration::from_mins(1);

/// The pause after a refusal over a rate limit that sets no time to wait. GitHub asks for it:
/// "Otherwise, wait for at least one minute before retrying."
/// (<https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit>).
const RATE_LIMIT_PAUSE: Duration = Duration::from_mins(1);

/// The requests still allowed by a host in its rate limit window, sent with a refusal over the
/// rate limit (same source as [`RATE_LIMIT_PAUSE`]).
const RATE_LIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");

/// The time in UTC epoch seconds after which a rate-limited client may try again (same source as
/// [`RATE_LIMIT_PAUSE`]).
const RATE_LIMIT_RESET: HeaderName = HeaderName::from_static("x-ratelimit-reset");

/// The value of [`RATE_LIMIT_REMAINING`] when the rate limit of a host is used up.
const NO_REQUESTS_REMAINING: &str = "0";

const TEMPORARY_STATUSES: [StatusCode; 7] = [
    StatusCode::REQUEST_TIMEOUT,
    StatusCode::TOO_EARLY,
    StatusCode::TOO_MANY_REQUESTS,
    StatusCode::INTERNAL_SERVER_ERROR,
    StatusCode::BAD_GATEWAY,
    StatusCode::SERVICE_UNAVAILABLE,
    StatusCode::GATEWAY_TIMEOUT,
];

/// Why a transfer from a host failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferFailure {
    /// The connection to the host failed, or broke before the response ended.
    Connection,
    /// The browser does not let the page read the response of another origin.
    CrossOriginRefused,
    /// The client did not send the request or read its response, as for an untrusted certificate
    /// of the host, a redirect outside its rules or an undecodable body.
    ClientRefused,
    /// The host answered with a status other than the one asked for.
    Status(StatusRefusal),
}

/// A response of a host with a status other than the one asked for, with the facts in its
/// headers about trying again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusRefusal {
    status: StatusCode,
    retry_at: Option<RetryAt>,
    rate_limited: bool,
}

/// When a host asked to be tried again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetryAt {
    After(Duration),
    At(SystemTime),
}

impl RetryAt {
    fn wait_from(self, now: SystemTime) -> Duration {
        match self {
            Self::After(wait) => wait,
            Self::At(time) => time.duration_since(now).unwrap_or(Duration::ZERO),
        }
    }
}

impl fmt::Display for TransferFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(refusal) => {
                write!(f, "the host returned status {}", refusal.status.as_u16())
            }
            Self::CrossOriginRefused => f.write_str("the host does not let this page read it"),
            Self::ClientRefused => f.write_str("the client stopped the transfer"),
            Self::Connection => f.write_str("the connection failed"),
        }
    }
}

impl Error for TransferFailure {}

impl TransferFailure {
    /// The failure of a response with `status` and `headers`. A host returns 429 for a request
    /// over its rate limit, or 403 with a time to try again.
    #[must_use]
    pub fn of_response(status: StatusCode, headers: &HeaderMap) -> Self {
        let retry_at = retry_at(headers);
        let rate_limited = status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN && retry_at.is_some());
        Self::Status(StatusRefusal {
            status,
            retry_at,
            rate_limited,
        })
    }

    /// The failure of a response of the GitHub REST API with `status` and `headers`. The API
    /// returns 403 or 429 for a request over its primary or secondary rate limit, with or
    /// without a time to try again
    /// (<https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit>).
    #[must_use]
    pub fn of_github_api_response(status: StatusCode, headers: &HeaderMap) -> Self {
        Self::Status(StatusRefusal {
            status,
            retry_at: retry_at(headers),
            rate_limited: matches!(
                status,
                StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
            ),
        })
    }

    /// The status of the response from the host, none without a response.
    #[must_use]
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Status(refusal) => Some(refusal.status),
            Self::Connection | Self::CrossOriginRefused | Self::ClientRefused => None,
        }
    }

    /// Whether a later try of the same request may succeed: after a failed connection, a refusal
    /// over a rate limit, or a status for a passing fault of the host.
    #[must_use]
    pub fn is_temporary(&self) -> bool {
        match self {
            Self::Connection => true,
            Self::CrossOriginRefused | Self::ClientRefused => false,
            Self::Status(refusal) => {
                refusal.rate_limited || TEMPORARY_STATUSES.contains(&refusal.status)
            }
        }
    }

    /// The wait from `now` asked for by the host before the next try, from `Retry-After` or
    /// from the reset of a used-up rate limit; none when the host did not ask for a wait.
    #[must_use]
    pub fn wait_asked(&self, now: SystemTime) -> Option<Duration> {
        match self {
            Self::Status(refusal) => refusal.retry_at.map(|retry_at| retry_at.wait_from(now)),
            Self::Connection | Self::CrossOriginRefused | Self::ClientRefused => None,
        }
    }

    /// Whether the host does not have bytes for the range asked for by the request.
    #[must_use]
    pub fn refuses_range(&self) -> bool {
        self.status() == Some(StatusCode::RANGE_NOT_SATISFIABLE)
    }

    fn is_rate_limited(&self) -> bool {
        matches!(self, Self::Status(refusal) if refusal.rate_limited)
    }
}

/// When the headers of a refusal ask to try again: `Retry-After` in seconds or as an HTTP date
/// (RFC 9110, section 10.2.3), else the reset of a used-up rate limit. A value that reads as
/// neither counts as missing.
fn retry_at(headers: &HeaderMap) -> Option<RetryAt> {
    let text = |name: &HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
    let seconds = |text: &str| text.trim().parse().ok().map(Duration::from_secs);
    let retry_after = text(&RETRY_AFTER).and_then(|text| {
        seconds(text)
            .map(RetryAt::After)
            .or_else(|| httpdate::parse_http_date(text.trim()).ok().map(RetryAt::At))
    });
    retry_after.or_else(|| {
        text(&RATE_LIMIT_REMAINING)
            .is_some_and(|remaining| remaining.trim() == NO_REQUESTS_REMAINING)
            .then(|| text(&RATE_LIMIT_RESET).and_then(seconds))
            .flatten()
            .map(|reset| RetryAt::At(SystemTime::UNIX_EPOCH + reset))
    })
}

/// How long to wait before the next try.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pause {
    /// The wait asked for by the host.
    Exactly(Duration),
    /// A wait of random length up to this one, so that clients that failed together do not try
    /// again together.
    UpTo(Duration),
}

impl Pause {
    /// The wait of this pause for `spread`, a random number from 0 to 1.
    #[must_use]
    pub fn pick(self, spread: f64) -> Duration {
        match self {
            Self::Exactly(time) => time,
            Self::UpTo(longest) => longest.mul_f64(spread.clamp(0.0, 1.0)),
        }
    }
}

/// The pause before try `attempt + 1` after `failure`, or none when `failure` is not known to be
/// temporary. The client's own pause doubles with each try up to one minute. The pause is the wait
/// that the host asked for when it is longer than the client's own pause, one minute after a
/// refusal over a rate limit that sets no wait, and otherwise a random pause up to the client's own.
#[must_use]
pub fn pause_before_retry(
    failure: &TransferFailure,
    attempt: u32,
    now: SystemTime,
) -> Option<Pause> {
    if !failure.is_temporary() {
        return None;
    }
    let own_pause = longest_own_pause(attempt);
    Some(match failure.wait_asked(now) {
        Some(wait) => Pause::Exactly(wait.max(own_pause)),
        None if failure.is_rate_limited() => Pause::Exactly(RATE_LIMIT_PAUSE),
        None => Pause::UpTo(own_pause),
    })
}

fn longest_own_pause(attempt: u32) -> Duration {
    FIRST_PAUSE
        .saturating_mul(
            1_u32
                .checked_shl(attempt.saturating_sub(1))
                .unwrap_or(u32::MAX),
        )
        .min(LONGEST_PAUSE)
}
