use crate::hardware::snp::{Collateral, CollateralPaths};
use crate::hardware::verified_cache::{Download, VerifiedCache};
use crate::transport::retry::{fetch_material_until, material_deadline};
use crate::utils::errors::{protocol, VerificationError};
use crate::utils::validate_verifier_url;
use crate::{AmdCpuVerifier, SnpReportEvidence, SnpReportVerificationResult};
use bytes::Bytes;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_AMD_KDS_URL: &str = "https://kdsintf.amd.com";
type Entry = Arc<Download<String, Bytes>>;
type Cache = Arc<VerifiedCache<String, Bytes>>;

/// Built-in AMD SEV-SNP verifier. Uses AMD KDS by default.
#[derive(Clone, Debug)]
pub struct DefaultAmdCpuVerifier {
    kds_url: String,
    cache: Cache,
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
            cache: Arc::new(VerifiedCache::new()),
        }
    }

    async fn fetch(
        &self,
        evidence: &SnpReportEvidence,
    ) -> Result<(Entry, Option<Entry>, Option<Entry>), VerificationError> {
        validate_verifier_url(&self.kds_url, "kds_url", false)?;
        let paths = evidence.collateral_paths().map_err(invalid_report)?;
        fetch(&self.kds_url, paths, &self.cache).await
    }

    pub(crate) async fn collateral(
        &self,
        evidence: &SnpReportEvidence,
    ) -> Result<crate::AmdSnpCollateral, VerificationError> {
        let (crl, vcek, chain) = self.fetch(evidence).await?;
        Ok(crate::AmdSnpCollateral {
            crl: crl.value.to_vec(),
            vcek: vcek.map(|e| e.value.to_vec()),
            chain: chain.map(|e| e.value.to_vec()),
        })
    }

    async fn verify_at(
        &self,
        evidence: &SnpReportEvidence,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<SnpReportVerificationResult, VerificationError> {
        let (crl, vcek, chain) = self.fetch(evidence).await?;
        let collateral = Collateral {
            crl: &crl.value,
            chain: chain.as_ref().map(|e| e.value.as_ref()),
            vcek: vcek.as_ref().map(|e| e.value.as_ref()),
        };
        let claims = verify_with_collateral(evidence, collateral, now())
            .inspect_err(|error| evict_expired_crl(&self.cache, &crl, error))
            .map_err(invalid_report)?;
        for entry in [Some(crl), vcek, chain].into_iter().flatten() {
            self.cache.remember(entry);
        }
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

fn evict_expired_crl(cache: &Cache, crl: &Entry, error: &anyhow::Error) {
    if error.to_string() == "AMD CRL outside validity period" {
        cache.evict(crl);
    }
}

async fn fetch(
    kds_url: &str,
    paths: CollateralPaths,
    cache: &Cache,
) -> Result<(Entry, Option<Entry>, Option<Entry>), VerificationError> {
    let client = reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)?;
    let base = kds_url.trim_end_matches('/');
    let get = |path: String| fetch_url(cache, &client, format!("{base}{path}"));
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

async fn fetch_url(
    cache: &Cache,
    client: &reqwest::Client,
    url: String,
) -> Result<Entry, VerificationError> {
    let request = client.get(&url);
    let shared = cache.clone();
    cache
        .get_entry(url.clone(), async move {
            // During backoff another verifier call may authenticate an earlier download.
            let mut reused = None;
            let result = fetch_material_until(request, material_deadline(), true, || {
                reused = shared.peek(&url);
                reused.is_some()
            })
            .await;
            match result {
                Ok(Some(response))
                    if response.status == reqwest::StatusCode::OK && !response.body.is_empty() =>
                {
                    Ok(Download::new(url, response.body))
                }
                Ok(None) => reused.ok_or(VerificationError::QuoteCollateralUnavailable),
                _ => Err(VerificationError::QuoteCollateralUnavailable),
            }
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, Instant};
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    fn detached_snp() -> SnpReportEvidence {
        use crate::hardware::dstack::{Evidence, Prepared};
        let proof = Evidence::decode(&hex::encode(include_bytes!(
            "../../../test-fixtures/turin.scale"
        )))
        .unwrap();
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
                include_bytes!("../../../test-fixtures/turin.crl").as_slice(),
            ),
            (
                paths.vcek_path.unwrap(),
                include_bytes!("../../../test-fixtures/turin-vcek.pem").as_slice(),
            ),
            (
                paths.chain_path.unwrap(),
                include_bytes!("../../../test-fixtures/turin-ask.der").as_slice(),
            ),
        ] {
            for (prefix, count) in [("/proxy/amd", 2), ("/other%3F%23/amd", 1)] {
                let target = format!("{prefix}{path}");
                Mock::given(method("GET"))
                    .and(move |req: &wiremock::Request| {
                        req.url[url::Position::BeforePath..] == target
                    })
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                    .expect(count)
                    .mount(&server)
                    .await;
            }
        }
        let now = || UNIX_EPOCH + Duration::from_secs(1_797_292_800);
        let verifier = DefaultAmdCpuVerifier::new(format!("{}/proxy/amd/", server.uri()));
        let independent = DefaultAmdCpuVerifier::new(format!("{}/proxy/amd", server.uri()));
        let other = DefaultAmdCpuVerifier::new(format!("{}/other%3F%23/amd", server.uri()));
        for v in [&verifier, &verifier, &independent, &other] {
            let claims = v.verify_at(&evidence, now).await.unwrap();
            assert_eq!(claims.report_data, evidence.report[0x50..0x90]);
        }
        let mut tampered = evidence;
        tampered.report[0x2a0] ^= 1;
        let err = verifier.verify_at(&tampered, now).await.unwrap_err();
        assert_eq!(err.code(), "quote.verification_failed");
    }

    #[tokio::test]
    async fn shared_retry_and_verified_cache_expiry() {
        let cache = Arc::new(VerifiedCache::new());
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
        let get = || fetch_url(&cache, &client, url.clone());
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
        cache.remember(entry);
        tokio::time::advance(Duration::from_secs(29)).await;
        let cached = get().await.unwrap();
        assert_eq!(cached.expires, expires);
        cache.remember(cached);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_eq!(get().await.unwrap().value, "ok");
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn reuses_collateral_verified_during_backoff() {
        let cache = Arc::new(VerifiedCache::new());
        let server = MockServer::start().await;
        let url = format!("{}/verified-during-backoff", server.uri());
        let entry = Download::new(url.clone(), Bytes::from_static(b"ok"));
        let verified = entry.clone();
        let cache_copy = cache.clone();
        Mock::given(method("GET"))
            .respond_with(move |_: &wiremock::Request| {
                cache_copy.remember(verified.clone());
                ResponseTemplate::new(429).insert_header("Retry-After", "0")
            })
            .expect(1)
            .mount(&server)
            .await;
        let result = fetch_url(&cache, &reqwest::Client::new(), url)
            .await
            .unwrap();
        assert_eq!(result.value, entry.value);
        assert_eq!(result.expires, entry.expires);
    }

    #[tokio::test]
    async fn refetches_expired_crl() {
        let cache = Arc::new(VerifiedCache::new());
        const NEXT_UPDATE: u64 = 1_799_456_400; // turin.crl
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("new"))
            .expect(1)
            .mount(&server)
            .await;
        let crl = Download::new(
            format!("{}/crl", server.uri()),
            Bytes::from_static(include_bytes!("../../../test-fixtures/turin.crl")),
        );
        let evidence = detached_snp();
        let verify = |now| {
            evidence.verify_report(
                Collateral {
                    crl: &crl.value,
                    chain: Some(include_bytes!("../../../test-fixtures/turin-ask.der")),
                    vcek: Some(include_bytes!("../../../test-fixtures/turin-vcek.pem")),
                },
                now,
            )
        };
        verify(NEXT_UPDATE - 1).unwrap();
        cache.remember(crl.clone());
        let error = verify(NEXT_UPDATE).expect_err("expired CRL accepted");
        evict_expired_crl(&cache, &crl, &error);
        let fresh = fetch_url(&cache, &reqwest::Client::new(), crl.key.clone())
            .await
            .unwrap();
        assert_eq!(fresh.value, "new");
        cache.remember(fresh);
        evict_expired_crl(&cache, &crl, &error);
        assert_eq!(cache.peek(&crl.key).unwrap().value, "new");
    }

    #[tokio::test]
    async fn missing_retry_hint_waits_ten_seconds() {
        let cache = Arc::new(VerifiedCache::new());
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
        let entry = fetch_url(
            &cache,
            &reqwest::Client::new(),
            format!("{}/no-hint", server.uri()),
        )
        .await
        .unwrap();
        assert_eq!(entry.value, "ok");
        assert!(start.elapsed() >= Duration::from_secs(10));
    }

    #[tokio::test]
    async fn throttling_is_bounded_and_failures_are_not_cached() {
        let cache = Arc::new(VerifiedCache::new());
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        for (delay, count) in [("0", 3), ("60", 1)] {
            server.reset().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", delay))
                .mount(&server)
                .await;
            assert!(matches!(
                fetch_url(&cache, &client, server.uri()).await,
                Err(VerificationError::QuoteCollateralUnavailable)
            ));
            assert_eq!(server.received_requests().await.unwrap().len(), count);
        }
    }
}
