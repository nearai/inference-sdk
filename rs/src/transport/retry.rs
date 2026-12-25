use crate::{ApiError, ApiResource, ApiTransportReason};
use reqwest::{header::HeaderMap, StatusCode};
use std::{
    error::Error,
    io,
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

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
        self.http_status(status, headers, &[]);
    }

    pub fn http_status(&mut self, status: StatusCode, headers: &HeaderMap, extra: &[u16]) -> bool {
        if !retryable_status(status, headers, extra) {
            return false;
        }
        self.delay = RetryDelay::from_headers(headers);
        true
    }
}

pub(crate) fn retryable_status(status: StatusCode, headers: &HeaderMap, extra: &[u16]) -> bool {
    let code = status.as_u16();
    if code < 300 {
        return false;
    }
    match headers.get("x-should-retry").and_then(|v| v.to_str().ok()) {
        Some("false") => false,
        Some("true") => true,
        _ => matches!(code, 408 | 409 | 429 | 500..=599) || extra.contains(&code),
    }
}

fn retry_after(headers: &HeaderMap) -> Option<f64> {
    let header = |key: &str| {
        headers
            .get(key)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    };
    header("retry-after-ms")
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
        })
}

impl RetryDelay {
    pub(crate) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        if headers.get("x-should-retry").is_some_and(|v| v == "false") {
            return None;
        }
        match retry_after(headers) {
            Some(s) if s > 120.0 => None,
            Some(s) => Some(Self::After(Duration::from_secs_f64(s))),
            None => Some(Self::Backoff),
        }
    }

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

pub(crate) struct MaterialResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: bytes::Bytes,
}

#[derive(Debug)]
pub(crate) struct MaterialError {
    pub status: Option<StatusCode>,
    pub retryable: bool,
}

impl MaterialError {
    fn network(error: reqwest::Error) -> Self {
        let mut attempt = Attempt::default();
        attempt.transport(error, ApiResource::ModelAttestation);
        Self {
            status: None,
            retryable: attempt.delay.is_some(),
        }
    }
}

pub(crate) fn material_deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

// The deadline includes the body read and both retries. Decoding and verification
// happen after this call and can never cause another HTTP attempt.
pub(crate) async fn fetch_material(
    request: reqwest::RequestBuilder,
    deadline: Option<Instant>,
) -> Result<MaterialResponse, MaterialError> {
    fetch_material_until(
        request,
        deadline.unwrap_or_else(material_deadline),
        false,
        || false,
    )
    .await
    .map(|v| v.expect("unconditional request"))
}

pub(crate) async fn fetch_material_until(
    request: reqwest::RequestBuilder,
    deadline: Instant,
    kds: bool,
    mut stop_if_cached: impl FnMut() -> bool,
) -> Result<Option<MaterialResponse>, MaterialError> {
    let mut index = 0;
    let timed_out = || MaterialError {
        status: None,
        retryable: true,
    };
    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let next = request.try_clone().ok_or(MaterialError {
            status: None,
            retryable: false,
        })?;
        let result = tokio::time::timeout_at(deadline, material_attempt(next, kds))
            .await
            .map_err(|_| timed_out())?;
        let (error, delay) = match result {
            Ok(response) => return Ok(Some(response)),
            Err(failure) => failure,
        };
        let wait = delay.duration(index);
        if !error.retryable
            || index >= 2
            || wait >= deadline.saturating_duration_since(Instant::now())
        {
            return Err(error);
        }
        tokio::time::sleep(wait).await;
        if stop_if_cached() {
            return Ok(None);
        }
        index += 1;
    }
}

async fn material_attempt(
    request: reqwest::RequestBuilder,
    kds: bool,
) -> Result<MaterialResponse, (MaterialError, RetryDelay)> {
    let network = |err| (MaterialError::network(err), RetryDelay::Backoff);
    let response = request.send().await.map_err(network)?;
    let status = response.status();
    let headers = response.headers().clone();
    if status.is_client_error() || status.is_server_error() {
        let retryable = matches!(status.as_u16(), 408 | 429 | 500..=599)
            && !headers.get("x-should-retry").is_some_and(|h| h == "false");
        let delay = match retry_after(&headers) {
            Some(seconds) => RetryDelay::After(Duration::from_secs_f64(seconds.min(30.0))),
            None if kds && status == StatusCode::TOO_MANY_REQUESTS => {
                RetryDelay::After(Duration::from_secs(10))
            }
            None => RetryDelay::Backoff,
        };
        return Err((
            MaterialError {
                status: Some(status),
                retryable,
            },
            delay,
        ));
    }
    let body = if status.is_success() {
        response.bytes().await.map_err(network)?
    } else {
        bytes::Bytes::new()
    };
    Ok(MaterialResponse {
        status,
        headers,
        body,
    })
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
