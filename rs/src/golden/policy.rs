//! Time windows and revocations for a single Golden Measurements decision.
use super::error;
use crate::VerificationError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use std::{sync::LazyLock, time::SystemTime};

// Chrono alone accepts excess fractional digits and alternate separators.
pub(super) fn timestamp(value: &str) -> Option<DateTime<Utc>> {
    static FORMAT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$").unwrap()
    });
    if value.starts_with("0000") || !FORMAT.is_match(value) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn parse_time<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<DateTime<Utc>, D::Error> {
    timestamp(&String::deserialize(d)?).ok_or_else(|| serde::de::Error::custom("invalid timestamp"))
}

fn optional_time<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<DateTime<Utc>>, D::Error> {
    parse_time(d).map(Some)
}

#[derive(Debug, Deserialize)]
pub(super) struct Window {
    #[serde(deserialize_with = "parse_time")]
    valid_from: DateTime<Utc>,
    #[serde(default, deserialize_with = "optional_time")]
    revoked_at: Option<DateTime<Utc>>,
}
pub(super) struct Decision {
    pub(super) now: DateTime<Utc>,
    pub(super) revoked: Option<(DateTime<Utc>, &'static str)>,
}
impl Decision {
    pub(super) fn new() -> Self {
        Self {
            now: SystemTime::now().into(),
            revoked: None,
        }
    }
    pub(super) fn active(&mut self, window: &Window, reason: &'static str) -> bool {
        if let Some(end) = window.revoked_at {
            if self.revoked.is_none_or(|(previous, _)| end < previous) {
                self.revoked = Some((end, reason));
            }
            if self.now >= end {
                return false;
            }
        }
        window.valid_from <= self.now
    }
    pub(super) fn finish(self, now: DateTime<Utc>) -> Result<(), VerificationError> {
        if let Some((end, reason)) = self.revoked {
            if now >= end {
                return Err(error(reason));
            }
        }
        Ok(())
    }
}
