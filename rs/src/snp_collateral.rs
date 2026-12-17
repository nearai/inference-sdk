use crate::errors::VerificationError;
use crate::retry::{Attempt, RetryDelay, VERIFICATION_TIMEOUT};
use crate::snp::CollateralPaths;
use crate::verified_cache::{Download, VerifiedCache};
use bytes::Bytes;
use std::{sync::Arc, time::Duration};
use tokio::time::{timeout_at, Instant};

const AMD_KDS_API_URL: &str = "https://kdsintf.amd.com";
const RETRY_DELAY: Duration = Duration::from_secs(10);
type Entry = Arc<Download<String, Bytes>>;
static CACHE: VerifiedCache<String, Bytes> = VerifiedCache::new();

pub(crate) fn evict_expired_crl(crl: &Entry, error: &anyhow::Error) {
    if error.to_string() == "AMD CRL outside validity period" {
        CACHE.evict(crl);
    }
}

pub(crate) fn cache_verified(entries: impl IntoIterator<Item = Entry>) {
    for entry in entries {
        CACHE.remember(entry);
    }
}

pub(crate) async fn fetch(
    paths: CollateralPaths,
) -> Result<(Entry, Option<Entry>, Option<Entry>), VerificationError> {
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

async fn fetch_url(client: &reqwest::Client, url: String) -> Result<Entry, VerificationError> {
    let client = client.clone();
    CACHE
        .get_entry(url.clone(), async move {
            let deadline = Instant::now() + VERIFICATION_TIMEOUT;
            timeout_at(deadline, download(&client, url, deadline))
                .await
                .ok()
                .flatten()
                .ok_or(VerificationError::QuoteCollateralUnavailable)
        })
        .await
}

fn retry_delay(response: &reqwest::Response, remaining: Duration) -> Option<Duration> {
    if response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS {
        return None;
    }
    let mut attempt = Attempt::default();
    attempt.status(response.status(), response.headers());
    let delay = match attempt.delay {
        Some(RetryDelay::After(delay)) => delay,
        Some(RetryDelay::Backoff)
            if !response.headers().contains_key("retry-after")
                && !response.headers().contains_key("retry-after-ms") =>
        {
            RETRY_DELAY
        }
        _ => return None,
    };
    (delay < remaining).then_some(delay)
}

async fn download(client: &reqwest::Client, url: String, deadline: Instant) -> Option<Entry> {
    let mut response = client.get(&url).send().await.ok()?;
    if let Some(delay) = retry_delay(
        &response,
        deadline.saturating_duration_since(Instant::now()),
    ) {
        drop(response);
        tokio::time::sleep(delay).await;
        if let Some(entry) = CACHE.peek(&url) {
            return Some(entry);
        }
        response = client.get(&url).send().await.ok()?;
    }
    if !response.status().is_success() {
        return None;
    }
    Some(Download::new(url, response.bytes().await.ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn shared_retry_and_verified_cache_expiry() {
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
        for body in [&a, &b, &c] {
            assert_eq!(body.value, "ok");
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        let entry = get().await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        tokio::time::pause();
        let expires = entry.expires;
        cache_verified([entry]);
        tokio::time::advance(Duration::from_secs(29)).await;
        let cached = get().await.unwrap();
        assert_eq!(cached.expires, expires);
        cache_verified([cached]);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_eq!(get().await.unwrap().value, "ok");
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn reuses_collateral_verified_during_backoff() {
        let server = MockServer::start().await;
        let url = format!("{}/verified-during-backoff", server.uri());
        let entry = Download::new(url.clone(), Bytes::from_static(b"ok"));
        let verified = entry.clone();
        Mock::given(method("GET"))
            .respond_with(move |_: &wiremock::Request| {
                cache_verified([verified.clone()]);
                ResponseTemplate::new(429).insert_header("Retry-After", "0")
            })
            .expect(1)
            .mount(&server)
            .await;
        let result = fetch_url(&reqwest::Client::new(), url).await.unwrap();
        assert_eq!(result.value, entry.value);
        assert_eq!(result.expires, entry.expires);
    }

    #[tokio::test]
    async fn refetches_expired_crl() {
        use crate::{dstack::Evidence, snp::Collateral};

        const NEXT_UPDATE: u64 = 1_799_456_400; // turin.crl
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("new"))
            .expect(1)
            .mount(&server)
            .await;
        let crl = Download::new(
            format!("{}/crl", server.uri()),
            Bytes::from_static(include_bytes!("dstack/fixtures/turin.crl")),
        );
        let proof =
            Evidence::decode(&hex::encode(include_bytes!("dstack/fixtures/turin.scale"))).unwrap();
        let verify = |now| {
            proof.verify_snp_report(
                Collateral {
                    crl: &crl.value,
                    chain: Some(include_bytes!("snp/turin-ask.der")),
                    vcek: Some(include_bytes!("dstack/fixtures/turin-vcek.pem")),
                },
                now,
            )
        };
        verify(NEXT_UPDATE - 1).unwrap();
        cache_verified([crl.clone()]);
        let error = verify(NEXT_UPDATE).err().expect("expired CRL accepted");
        evict_expired_crl(&crl, &error);
        let fresh = fetch_url(&reqwest::Client::new(), crl.key.clone())
            .await
            .unwrap();
        assert_eq!(fresh.value, "new");
        cache_verified([fresh]);
        evict_expired_crl(&crl, &error);
        assert_eq!(CACHE.peek(&crl.key).unwrap().value, "new");
    }

    #[tokio::test]
    async fn missing_retry_hint_waits_ten_seconds() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&server)
            .await;
        let start = Instant::now();
        let entry = fetch_url(&reqwest::Client::new(), format!("{}/no-hint", server.uri()))
            .await
            .unwrap();
        assert_eq!(entry.value, "ok");
        assert!(start.elapsed() >= Duration::from_secs(10));
    }

    #[tokio::test]
    async fn fallback_uses_remaining_time() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let response = reqwest::Client::new()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        for (elapsed, expected) in [(6, Some(Duration::from_secs(10))), (20, None)] {
            assert_eq!(
                retry_delay(
                    &response,
                    VERIFICATION_TIMEOUT - Duration::from_secs(elapsed)
                ),
                expected
            );
        }
    }

    #[tokio::test]
    async fn throttling_is_bounded_and_failures_are_not_cached() {
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        for (delay, count) in [("0", 2), ("30", 1), ("invalid", 1)] {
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
