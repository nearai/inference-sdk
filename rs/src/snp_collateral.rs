use crate::errors::VerificationError;
use crate::retry::{Attempt, RetryDelay};
use crate::snp::CollateralPaths;
use bytes::Bytes;
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::Duration,
};
use tokio::time::{timeout_at, Instant};

const AMD_KDS_API_URL: &str = "https://kdsintf.amd.com";
type Download = WeakShared<BoxFuture<'static, Result<Bytes, VerificationError>>>;
type Key = (tokio::runtime::Id, String);
static PENDING: LazyLock<Mutex<HashMap<Key, Download>>> = LazyLock::new(Mutex::default);

pub(crate) async fn fetch(
    paths: CollateralPaths,
) -> Result<(Bytes, Option<Bytes>, Option<Bytes>), VerificationError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)?;
    let get = |path: String| fetch_url(&client, format!("{AMD_KDS_API_URL}{path}"));
    let optional = async |path: Option<String>| match path {
        Some(path) => get(path).await.map(Some),
        None => Ok(None),
    };
    futures_util::try_join!(
        get(paths.crl_path),
        optional(paths.vcek_path),
        optional(paths.chain_path)
    )
}

// Share only an in-flight download on this runtime. Dropping all waiters cancels it.
async fn fetch_url(client: &reqwest::Client, url: String) -> Result<Bytes, VerificationError> {
    let key = (tokio::runtime::Handle::current().id(), url);
    let flight = {
        let mut pending = PENDING.lock().unwrap();
        pending.retain(|_, f| f.upgrade().is_some());
        if let Some(flight) = pending.get(&key).and_then(WeakShared::upgrade) {
            flight
        } else {
            let client = client.clone();
            let url = key.1.clone();
            let flight = async move {
                let deadline = Instant::now() + Duration::from_secs(15);
                timeout_at(deadline, download(&client, &url, deadline))
                    .await
                    .ok()
                    .flatten()
                    .ok_or(VerificationError::QuoteCollateralUnavailable)
            }
            .boxed()
            .shared();
            pending.insert(key, flight.downgrade().expect("live download"));
            flight
        }
    };
    flight.await
}

async fn download(client: &reqwest::Client, url: &str, deadline: Instant) -> Option<Bytes> {
    let mut response = client.get(url).send().await.ok()?;
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let mut attempt = Attempt::default();
        attempt.status(response.status(), response.headers());
        if let Some(RetryDelay::After(delay)) = attempt.delay {
            if Instant::now() + delay < deadline {
                drop(response);
                tokio::time::sleep(delay).await;
                response = client.get(url).send().await.ok()?;
            }
        }
    }
    if !response.status().is_success() {
        return None;
    }
    response.bytes().await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn overlapping_downloads_share_one_retry_but_later_calls_fetch_again() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let client = reqwest::Client::new();
        let url = format!("{}/vcek/v1/Turin/chip?fmcSPL=1", server.uri());
        let get = || fetch_url(&client, url.clone());
        let start = Instant::now();
        let (a, b, c) = tokio::try_join!(get(), get(), get()).unwrap();
        assert!(start.elapsed() >= Duration::from_secs(1));
        for body in [a, b, c] {
            assert_eq!(body, "ok");
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert_eq!(get().await.unwrap(), "ok");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn throttling_is_bounded_and_failures_are_not_cached() {
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        for (delay, count) in [("0", 2), ("60", 1), ("invalid", 1)] {
            server.reset().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", delay))
                .mount(&server)
                .await;
            assert!(matches!(
                fetch_url(&client, server.uri()).await,
                Err(VerificationError::QuoteCollateralUnavailable)
            ));
            assert_eq!(server.received_requests().await.unwrap().len(), count);
        }
    }
}
