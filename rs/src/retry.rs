use crate::{ApiError, ApiResource, ApiTransportReason};
use reqwest::{header::HeaderMap, StatusCode};
use std::{
    error::Error,
    io,
    time::{Duration, SystemTime},
};

pub(crate) enum RetryDelay {
    Backoff,
    After(Duration),
}

#[derive(Default)]
pub(crate) struct Attempt {
    pub delay: Option<RetryDelay>,
}

impl Attempt {
    pub fn transport(&mut self, error: reqwest::Error, resource: ApiResource) -> ApiError {
        let mut source = error.source();
        let mut transient = error.is_timeout();
        while let Some(cause) = source {
            if let Some(io) = cause.downcast_ref::<io::Error>() {
                transient |= matches!(
                    io.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::HostUnreachable
                );
            }
            if let Some(http) = cause.downcast_ref::<hyper::Error>() {
                transient |= http.is_incomplete_message() || http.is_closed();
            }
            source = cause.source();
        }
        if transient {
            self.delay = Some(RetryDelay::Backoff);
        }
        ApiError::Transport {
            resource,
            reason: ApiTransportReason::Request,
        }
    }

    pub fn status(&mut self, status: StatusCode, headers: &HeaderMap) {
        let header = |key: &str| headers.get(key).and_then(|v| v.to_str().ok());
        let hint = header("x-should-retry");
        if status.as_u16() < 300
            || hint == Some("false")
            || (hint != Some("true") && !matches!(status.as_u16(), 408 | 409 | 429 | 500..=599))
        {
            return;
        }
        let seconds = header("retry-after-ms")
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| *v >= 0.0)
            .map(|v| v / 1000.0)
            .or_else(|| {
                let raw = header("retry-after")?;
                if let Ok(value) = raw.parse::<f64>() {
                    return (value >= 0.0).then_some(value);
                }
                let date = httpdate::parse_http_date(raw).ok()?;
                Some(
                    date.duration_since(SystemTime::now())
                        .unwrap_or_default()
                        .as_secs_f64(),
                )
            });
        self.delay = match seconds {
            Some(s) if s > 120.0 => None,
            Some(s) => Some(RetryDelay::After(Duration::from_secs_f64(s))),
            None => Some(RetryDelay::Backoff),
        };
    }
}

impl RetryDelay {
    pub async fn sleep(self, index: u32) {
        let delay = match self {
            Self::After(delay) => delay,
            Self::Backoff => Duration::from_secs_f64(
                0.5 * f64::from(1u32 << index.min(4)) * (1.0 - rand::random::<f64>() / 4.0),
            ),
        };
        tokio::time::sleep(delay).await;
    }
}
