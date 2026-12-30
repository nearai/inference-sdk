use crate::errors::{protocol, VerificationError};
use crate::retry::{Attempt, RetryDelay};
use crate::snp::{Collateral, CollateralPaths};
use crate::util::validate_verifier_url;
use crate::verified_cache::{Download, VerifiedCache};
use crate::{AmdCpuVerifier, SnpReportEvidence, SnpReportVerificationResult};
use bytes::Bytes;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{timeout_at, Instant};

pub const DEFAULT_AMD_KDS_URL: &str = "https://kdsintf.amd.com";
const RETRY_DELAY: Duration = Duration::from_secs(10);
type Entry = Arc<Download<String, Bytes>>;
static CACHE: VerifiedCache<String, Bytes> = VerifiedCache::new();

/// Built-in AMD SEV-SNP verifier. Uses AMD KDS by default.
#[derive(Clone, Debug)]
pub struct DefaultAmdCpuVerifier {
    kds_url: String,
}

impl Default for DefaultAmdCpuVerifier {
    fn default() -> Self {
        Self::new(DEFAULT_AMD_KDS_URL)
    }
}

impl DefaultAmdCpuVerifier {
    /// Retrieve AMD collateral from a KDS-compatible base URL. The SDK retains
    /// its AMD trust roots and firmware policy.
    pub fn new(kds_url: impl Into<String>) -> Self {
        Self {
            kds_url: kds_url.into(),
        }
    }

    async fn verify_at(
        &self,
        evidence: &SnpReportEvidence,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<SnpReportVerificationResult, VerificationError> {
        validate_verifier_url(&self.kds_url, "kds_url", false)?;
        let paths = evidence.collateral_paths().map_err(invalid_report)?;
        let (crl, vcek, chain) = fetch(&self.kds_url, paths).await?;
        let collateral = Collateral {
            crl: &crl.value,
            chain: chain.as_ref().map(|e| e.value.as_ref()),
            vcek: vcek.as_ref().map(|e| e.value.as_ref()),
        };
        let claims = verify_with_collateral(evidence, collateral, now())
            .inspect_err(|error| evict_expired_crl(&crl, error))
            .map_err(invalid_report)?;
        cache_verified([Some(crl), vcek, chain].into_iter().flatten());
        Ok(claims)
    }
}

#[async_trait::async_trait]
impl AmdCpuVerifier for DefaultAmdCpuVerifier {
    async fn verify(
        &self,
        evidence: &SnpReportEvidence,
    ) -> Result<SnpReportVerificationResult, VerificationError> {
        self.verify_at(evidence, SystemTime::now).await
    }
}

pub(crate) fn verify_with_collateral(
    evidence: &SnpReportEvidence,
    collateral: Collateral<'_>,
    now: SystemTime,
) -> anyhow::Result<SnpReportVerificationResult> {
    evidence.verify_report(collateral, now.duration_since(UNIX_EPOCH)?.as_secs())
}

pub(crate) fn invalid_report(error: anyhow::Error) -> VerificationError {
    protocol("quote.verification_failed", format!("{error:#}"))
}

fn evict_expired_crl(crl: &Entry, error: &anyhow::Error) {
    if error.to_string() == "AMD CRL outside validity period" {
        CACHE.evict(crl);
    }
}

fn cache_verified(entries: impl IntoIterator<Item = Entry>) {
    for entry in entries {
        CACHE.remember(entry);
    }
}

async fn fetch(
    kds_url: &str,
    paths: CollateralPaths,
) -> Result<(Entry, Option<Entry>, Option<Entry>), VerificationError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)?;
    let base = kds_url.trim_end_matches('/');
    let get = |path: String| fetch_url(&client, format!("{base}{path}"));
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
            let deadline = Instant::now() + Duration::from_secs(15);
            timeout_at(deadline, download(&client, url, deadline))
                .await
                .ok()
                .flatten()
                .ok_or(VerificationError::QuoteCollateralUnavailable)
        })
        .await
}

async fn download(client: &reqwest::Client, url: String, deadline: Instant) -> Option<Entry> {
    let mut response = client.get(&url).send().await.ok()?;
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let mut attempt = Attempt::default();
        attempt.status(response.status(), response.headers());
        let delay = match attempt.delay {
            Some(RetryDelay::After(delay)) => Some(delay),
            Some(RetryDelay::Backoff)
                if !response.headers().contains_key("retry-after")
                    && !response.headers().contains_key("retry-after-ms") =>
            {
                Some(RETRY_DELAY)
            }
            _ => None,
        };
        if let Some(delay) = delay {
            if Instant::now() + delay < deadline {
                drop(response);
                tokio::time::sleep(delay).await;
                if let Some(entry) = CACHE.peek(&url) {
                    return Some(entry);
                }
                response = client.get(&url).send().await.ok()?;
            }
        }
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

    fn detached_snp() -> SnpReportEvidence {
        use crate::dstack::{Evidence, Prepared};
        let proof =
            Evidence::decode(&hex::encode(include_bytes!("dstack/fixtures/turin.scale"))).unwrap();
        let Prepared::SevSnp(evidence) = proof.prepare().unwrap() else {
            panic!("expected SNP")
        };
        evidence
    }

    #[tokio::test]
    async fn kds_preserves_proxy_prefix_and_vcek_query_and_caches_by_full_url() {
        assert_eq!(
            DefaultAmdCpuVerifier::default().kds_url,
            "https://kdsintf.amd.com"
        );
        let server = MockServer::start().await;
        let evidence = detached_snp();
        assert!(evidence.cert_chain.is_empty());
        let paths = evidence.collateral_paths().unwrap();
        for (path, body) in [
            (
                paths.crl_path,
                include_bytes!("dstack/fixtures/turin.crl").as_slice(),
            ),
            (
                paths.vcek_path.unwrap(),
                include_bytes!("dstack/fixtures/turin-vcek.pem").as_slice(),
            ),
            (
                paths.chain_path.unwrap(),
                include_bytes!("snp/turin-ask.der").as_slice(),
            ),
        ] {
            for prefix in ["/proxy/amd", "/other%3F%23/amd"] {
                let target = format!("{prefix}{path}");
                Mock::given(method("GET"))
                    .and(move |req: &wiremock::Request| {
                        req.url[url::Position::BeforePath..] == target
                    })
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
        }
        let now = || UNIX_EPOCH + Duration::from_secs(1_797_292_800);
        for prefix in ["/proxy/amd/", "/proxy/amd", "/other%3F%23/amd"] {
            let verifier = DefaultAmdCpuVerifier::new(format!("{}{prefix}", server.uri()));
            let claims = verifier.verify_at(&evidence, now).await.unwrap();
            assert_eq!(claims.report_data, evidence.report[0x50..0x90]);
        }
        let mut tampered = evidence;
        tampered.report[0x2a0] ^= 1;
        let verifier = DefaultAmdCpuVerifier::new(format!("{}/proxy/amd", server.uri()));
        let err = verifier.verify_at(&tampered, now).await.unwrap_err();
        assert_eq!(err.code(), "quote.verification_failed");
    }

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
        let evidence = detached_snp();
        let verify = |now| {
            evidence.verify_report(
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
        let error = verify(NEXT_UPDATE).expect_err("expired CRL accepted");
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
    async fn throttling_is_bounded_and_failures_are_not_cached() {
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        for (delay, count) in [("0", 2), ("60", 1), ("invalid", 1)] {
            server.reset().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", delay))
                .up_to_n_times(count as u64)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&server)
                .await;
            let url = format!("{}/vcek/v1/Turin/chip?fmcSPL=1", server.uri());
            let Err(error) = fetch_url(&client, url.clone()).await else {
                panic!("KDS retry budget exceeded for Retry-After {delay}");
            };
            assert!(matches!(
                error,
                VerificationError::QuoteCollateralUnavailable
            ));
            assert!(error.retryable());
            assert_eq!(server.received_requests().await.unwrap().len(), count);

            let entry = fetch_url(&client, url).await.unwrap();
            assert_eq!(entry.value, "ok");
            assert_eq!(server.received_requests().await.unwrap().len(), count + 1);
        }
    }
}
