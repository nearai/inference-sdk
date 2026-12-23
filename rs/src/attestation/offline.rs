//! Caller-owned collateral for network-free attestation verification.
use crate::hardware::{amd, intel, nvidia, snp};
use crate::{
    AmdCpuVerifier, IntelCpuVerifier, IntelTdxCollateral, NvidiaGpuVerifier, SnpReportEvidence,
    SnpReportVerificationResult, TdxQuoteVerificationResult, VerificationError,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CpuCollateral {
    Intel(IntelTdxCollateral),
    Amd(AmdSnpCollateral),
}

/// Raw KDS response bodies. Supply VCEK and chain only for reports without certificates.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AmdSnpCollateral {
    pub crl: Vec<u8>,
    pub vcek: Option<Vec<u8>>,
    pub chain: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GpuCollateral {
    Nvidia {
        /// Exact request body sent to NRAS for this JWT.
        request_payload: String,
        attestation_jwt: String,
        /// Public JWKS obtained from a trusted NVIDIA key source.
        /// Only accept keys from a trusted local archive or replace them with
        /// independently trusted keys before replaying an external archive.
        trusted_jwks: serde_json::Value,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayCollateral {
    pub cpu: CpuCollateral,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModelCollateral {
    pub cpu: CpuCollateral,
    pub gpu: Option<GpuCollateral>,
    /// Verify the independent manager quote only when its collateral is supplied.
    pub compose_manager: Option<CpuCollateral>,
}

pub(super) fn invalid_collateral(field: &str) -> VerificationError {
    VerificationError::InvalidInput {
        field: field.into(),
        reason: "invalid_collateral".into(),
    }
}

pub(super) struct LocalQuoteVerifier<'a>(pub(super) &'a CpuCollateral);

#[async_trait]
impl IntelCpuVerifier for LocalQuoteVerifier<'_> {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let CpuCollateral::Intel(raw) = self.0 else {
            return Err(invalid_collateral("collateral.cpu"));
        };
        let (bytes, parsed) = intel::parse_quote(quote)?;
        let collateral = raw
            .dcap(&parsed)
            .map_err(|_| invalid_collateral("collateral.cpu.collateral"))?;
        intel::verify_with_collateral(&bytes, &collateral)
    }
}

#[async_trait]
impl AmdCpuVerifier for LocalQuoteVerifier<'_> {
    async fn verify(
        &self,
        evidence: &SnpReportEvidence,
    ) -> Result<SnpReportVerificationResult, VerificationError> {
        self.verify_snp_at(evidence, std::time::SystemTime::now())
    }
}

impl LocalQuoteVerifier<'_> {
    fn verify_snp_at(
        &self,
        evidence: &SnpReportEvidence,
        now: std::time::SystemTime,
    ) -> Result<SnpReportVerificationResult, VerificationError> {
        let CpuCollateral::Amd(data) = self.0 else {
            return Err(invalid_collateral("collateral.cpu"));
        };
        let detached = evidence.cert_chain.is_empty();
        if data.crl.is_empty()
            || (detached
                && (data.vcek.as_ref().is_none_or(Vec::is_empty)
                    || data.chain.as_ref().is_none_or(Vec::is_empty)))
            || (!detached && (data.vcek.is_some() || data.chain.is_some()))
        {
            return Err(invalid_collateral("collateral.cpu"));
        }
        let collateral = snp::Collateral {
            crl: &data.crl,
            chain: data.chain.as_deref(),
            vcek: data.vcek.as_deref(),
        };
        amd::verify_with_collateral(evidence, collateral, now).map_err(amd::invalid_report)
    }
}

pub(super) struct LocalGpuVerifier<'a>(pub(super) Option<&'a GpuCollateral>);

#[async_trait]
impl NvidiaGpuVerifier for LocalGpuVerifier<'_> {
    async fn verify(&self, payload: &str) -> Result<(), VerificationError> {
        let Some(GpuCollateral::Nvidia {
            request_payload,
            attestation_jwt,
            trusted_jwks,
        }) = self.0
        else {
            return Err(invalid_collateral("collateral.gpu"));
        };
        if request_payload != payload {
            return Err(invalid_collateral("collateral.gpu"));
        }
        let jwks = serde_json::from_value(trusted_jwks.clone()).map_err(|_| {
            VerificationError::NrasResponseInvalid {
                reason: "invalid_jwks",
            }
        })?;
        nvidia::verify_nras_jwt(attestation_jwt, &jwks, &nvidia::payload_nonce(payload)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::dstack::{Evidence, Prepared};
    use std::time::{Duration, UNIX_EPOCH};

    #[tokio::test]
    async fn collects_and_replays_embedded_snp_and_the_exact_gpu_verdict() {
        use crate::{
            fetch_model_collateral, FetchedModelAttestations, HardwareSources, ModelAttestation,
            ModelClientBinding, SigningAlgo, SigningIdentity,
        };
        use wiremock::{
            matchers::{body_string, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let nonce = "11".repeat(32);
        let payload = format!(r#"{{ "nonce": "{nonce}", "evidence": "gpu" }}"#);
        let (jwt, trusted_jwks) = nvidia::tests::signed_verdict();
        Mock::given(method("POST"))
            .and(path("/nras"))
            .and(body_string(payload.clone()))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([["JWT", jwt]])),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/trusted-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&trusted_jwks))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/kds/vcek/v1/Turin/crl"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(include_bytes!("../../../test-fixtures/turin.crl")),
            )
            .expect(1)
            .mount(&server)
            .await;

        let sources = HardwareSources {
            kds_url: Some(format!("{}/kds", server.uri())),
            nras_url: Some(format!("{}/nras", server.uri())),
            jwks_url: Some(format!("{}/trusted-keys", server.uri())),
            ..Default::default()
        };
        let mut report = ModelAttestation::from_dstack(
            nonce.clone(),
            SigningIdentity {
                signing_algo: SigningAlgo::Ed25519,
                signing_address: "ab".repeat(32),
            },
            "{}".into(),
            hex::encode(include_bytes!(
                "../../../test-fixtures/turin-with-chain.scale"
            )),
        );
        report.nvidia_payload = Some(payload.clone());
        let binding = ModelClientBinding {
            nonce,
            key_mode: None,
            model_name: None,
            signing_algo: None,
        };
        let materials = fetch_model_collateral(&report, &binding, &sources)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        drop(server);

        let fetched = FetchedModelAttestations {
            attestations: vec![report],
            client_binding: binding,
        };
        let archive = serde_json::to_vec(&(fetched, materials)).unwrap();
        let (saved, materials): (FetchedModelAttestations, ModelCollateral) =
            serde_json::from_slice(&archive).unwrap();
        let report = &saved.attestations[0];
        let Prepared::SevSnp(evidence) =
            Evidence::decode(report.dstack_attestation.as_ref().unwrap())
                .unwrap()
                .prepare()
                .unwrap()
        else {
            panic!("expected SNP");
        };
        assert!(matches!(
            &materials.cpu,
            CpuCollateral::Amd(AmdSnpCollateral {
                chain: None,
                vcek: None,
                ..
            })
        ));
        LocalQuoteVerifier(&materials.cpu)
            .verify_snp_at(&evidence, UNIX_EPOCH + Duration::from_secs(1_797_292_800))
            .unwrap();
        let Some(GpuCollateral::Nvidia {
            trusted_jwks: keys, ..
        }) = &materials.gpu
        else {
            panic!("missing NVIDIA collateral");
        };
        // Pin the archive's signing keys against the independent JWKS source.
        assert_eq!(keys, &trusted_jwks);
        let verifier = LocalGpuVerifier(materials.gpu.as_ref());
        verifier
            .verify(report.nvidia_payload.as_deref().unwrap())
            .await
            .unwrap();
        assert_eq!(
            verifier
                .verify(&payload.replace("gpu", "other"))
                .await
                .unwrap_err()
                .code(),
            "input.invalid"
        );
        let unrelated = GpuCollateral::Nvidia {
            request_payload: payload.clone(),
            attestation_jwt: jwt,
            trusted_jwks: serde_json::json!({"keys":[]}),
        };
        let invalid = LocalGpuVerifier(Some(&unrelated));
        assert_eq!(
            invalid.verify(&payload).await.unwrap_err().code(),
            "gpu.jwt_verification_failed"
        );
    }

    #[test]
    fn supplied_snp_collateral_verifies_both_certificate_sources_without_kds() {
        let detached = include_bytes!("../../../test-fixtures/turin.scale").as_slice();
        let embedded = include_bytes!("../../../test-fixtures/turin-with-chain.scale").as_slice();
        let crl = include_bytes!("../../../test-fixtures/turin.crl").to_vec();
        let chain = include_bytes!("../../../test-fixtures/turin-ask.der").to_vec();
        let vcek = include_bytes!("../../../test-fixtures/turin-vcek.pem").to_vec();
        let supplied = AmdSnpCollateral {
            crl: crl.clone(),
            chain: Some(chain.clone()),
            vcek: Some(vcek),
        };
        let crl_only = AmdSnpCollateral {
            crl,
            chain: None,
            vcek: None,
        };
        const VALID: u64 = 1797292800;
        const EXPIRED: u64 = 1799456400;
        for (raw, data, timestamp, expected) in [
            (detached, supplied.clone(), VALID, None),
            (embedded, crl_only.clone(), VALID, None),
            (
                detached,
                AmdSnpCollateral {
                    crl: vec![],
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (
                detached,
                AmdSnpCollateral {
                    vcek: None,
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (
                detached,
                AmdSnpCollateral {
                    chain: None,
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (embedded, supplied.clone(), VALID, Some("input.invalid")),
            (
                detached,
                AmdSnpCollateral {
                    vcek: Some(chain),
                    ..supplied
                },
                VALID,
                Some("quote.verification_failed"),
            ),
            (
                embedded,
                crl_only,
                EXPIRED,
                Some("quote.verification_failed"),
            ),
        ] {
            let proof = Evidence::decode(&hex::encode(raw)).unwrap();
            let Prepared::SevSnp(evidence) = proof.prepare().unwrap() else {
                panic!("expected SNP")
            };
            let cpu = CpuCollateral::Amd(data);
            let result = LocalQuoteVerifier(&cpu)
                .verify_snp_at(&evidence, UNIX_EPOCH + Duration::from_secs(timestamp));
            match expected {
                Some(code) => assert_eq!(result.err().unwrap().code(), code),
                None => assert_eq!(result.unwrap().report_data, &detached[0x54..0x94]),
            }
        }
    }
}
