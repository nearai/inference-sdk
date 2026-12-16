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
        if transient(&error) {
            self.delay = Some(RetryDelay::Backoff);
        }
        ApiError::Transport {
            resource,
            reason: ApiTransportReason::Request,
        }
    }

    pub fn status(&mut self, status: StatusCode, headers: &HeaderMap) {
        let hint = headers.get("x-should-retry").and_then(|v| v.to_str().ok());
        if status.as_u16() < 300
            || hint == Some("false")
            || (hint != Some("true") && !matches!(status.as_u16(), 408 | 409 | 429 | 500..=599))
        {
            return;
        }
        self.delay = retry_after(headers);
    }
}

fn transient(error: &reqwest::Error) -> bool {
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
    transient
}

fn retry_after(headers: &HeaderMap) -> Option<RetryDelay> {
    let header = |key: &str| headers.get(key).and_then(|v| v.to_str().ok());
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
    match seconds {
        Some(s) if s > 120.0 => None,
        Some(s) => Some(RetryDelay::After(Duration::from_secs_f64(s))),
        None => Some(RetryDelay::Backoff),
    }
}

impl RetryDelay {
    fn duration(self, index: u32) -> Duration {
        match self {
            Self::After(delay) => delay,
            Self::Backoff => Duration::from_secs_f64(
                0.5 * f64::from(1u32 << index.min(4)) * (1.0 - rand::random::<f64>() / 4.0),
            ),
        }
    }

    pub async fn sleep(self, index: u32) {
        tokio::time::sleep(self.duration(index)).await;
    }
}

pub(crate) const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn fetch_verification(
    request: impl Fn() -> reqwest::RequestBuilder,
) -> Result<(StatusCode, bytes::Bytes), ()> {
    use tokio::time::{timeout_at, Instant};
    let deadline = Instant::now() + VERIFICATION_TIMEOUT;
    timeout_at(deadline, async {
        for attempt in 0..=2 {
            let result = request().send().await;
            let delay = match &result {
                Ok(response) if matches!(response.status().as_u16(), 408 | 429 | 500..=599) => {
                    retry_after(response.headers())
                }
                Err(error) if transient(error) => Some(RetryDelay::Backoff),
                _ => None,
            };
            if let Some(wait) = delay.map(|d| d.duration(attempt)) {
                if attempt < 2 && Instant::now() + wait < deadline {
                    drop(result);
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
            let response = result.map_err(|_| ())?;
            let status = response.status();
            let body = if status.is_success() {
                response.bytes().await.map_err(|_| ())?
            } else {
                bytes::Bytes::new()
            };
            return Ok((status, body));
        }
        unreachable!()
    })
    .await
    .map_err(|_| ())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn inference_retry_server_delay_and_exponential_backoff() {
        for (index, min_ms, max_ms) in [(0, 25, 25), (1, 750, 1000), (2, 1500, 2000)] {
            let mut headers = HeaderMap::new();
            if index == 0 {
                headers.insert("retry-after-ms", "25".parse().unwrap());
            }
            let mut attempt = Attempt::default();
            attempt.status(StatusCode::SERVICE_UNAVAILABLE, &headers);
            let start = tokio::time::Instant::now();
            attempt.delay.unwrap().sleep(index).await;
            // Tokio rounds sleeps up to the next millisecond.
            let elapsed = start.elapsed().as_millis();
            assert!(
                (min_ms..=max_ms + 1).contains(&elapsed),
                "delay {elapsed} ms"
            );
        }
    }
}
