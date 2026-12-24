//! Caller-owned collateral for network-free attestation verification.
use crate::{
    AmdCpuVerifier, IntelCpuVerifier, IntelTdxCollateral, NvidiaGpuVerifier, SnpReportEvidence,
    SnpReportVerificationResult, TdxQuoteVerificationResult, VerificationError,
};
use async_trait::async_trait;

/// Supply collateral for offline checks or pass the existing optional policy directly.
pub struct AttestationOptions<'a, P, C> {
    pub policy: Option<&'a P>,
    pub collateral: Option<&'a C>,
}

impl<'a, P, C> From<Option<&'a P>> for AttestationOptions<'a, P, C> {
    fn from(policy: Option<&'a P>) -> Self {
        Self {
            policy,
            collateral: None,
        }
    }
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum CpuCollateral {
    Intel(IntelTdxCollateral),
    Amd(AmdSnpCollateral),
}

/// Raw KDS response bodies. Supply VCEK and chain only for reports without certificates.
#[derive(Clone, Debug)]
pub struct AmdSnpCollateral {
    pub crl: Vec<u8>,
    pub vcek: Option<Vec<u8>>,
    pub chain: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum GpuCollateral {
    Nvidia {
        /// Exact request body sent to NRAS for this JWT.
        request_payload: String,
        attestation_jwt: String,
        /// Public JWKS obtained from a trusted NVIDIA key source.
        trusted_jwks: serde_json::Value,
    },
}

#[derive(Clone, Debug)]
pub struct GatewayCollateral {
    pub cpu: CpuCollateral,
}

#[derive(Clone, Debug)]
pub struct ModelCollateral {
    pub cpu: CpuCollateral,
    pub gpu: Option<GpuCollateral>,
    /// Verify the independent manager quote only when its collateral is supplied.
    pub compose_manager: Option<CpuCollateral>,
}

pub(crate) fn invalid(field: &str, reason: &str) -> VerificationError {
    VerificationError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

pub(crate) struct LocalQuoteVerifier<'a>(pub(crate) &'a CpuCollateral);

#[async_trait]
impl IntelCpuVerifier for LocalQuoteVerifier<'_> {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let CpuCollateral::Intel(raw) = self.0 else {
            return Err(invalid("collateral.cpu", "expected Intel TDX collateral"));
        };
        let (bytes, parsed) = crate::quote::parse_quote(quote)?;
        let collateral = raw
            .dcap(&parsed)
            .map_err(|e| invalid("collateral.cpu.collateral", &e.to_string()))?;
        crate::quote::verify_with_collateral(&bytes, &collateral)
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
            return Err(invalid("collateral.cpu", "expected AMD SNP collateral"));
        };
        let detached = evidence.cert_chain.is_empty();
        if data.crl.is_empty()
            || (detached
                && (data.vcek.as_ref().is_none_or(Vec::is_empty)
                    || data.chain.as_ref().is_none_or(Vec::is_empty)))
            || (!detached && (data.vcek.is_some() || data.chain.is_some()))
        {
            return Err(invalid("collateral.cpu", "invalid AMD SNP collateral"));
        }
        let collateral = crate::snp::Collateral {
            crl: &data.crl,
            chain: data.chain.as_deref(),
            vcek: data.vcek.as_deref(),
        };
        crate::snp_collateral::verify_with_collateral(evidence, collateral, now)
            .map_err(crate::snp_collateral::invalid_report)
    }
}

pub(crate) struct LocalGpuVerifier<'a> {
    pub(crate) collateral: Option<&'a GpuCollateral>,
    pub(crate) nonce: &'a str,
}

#[async_trait]
impl NvidiaGpuVerifier for LocalGpuVerifier<'_> {
    async fn verify(&self, payload: &str) -> Result<(), VerificationError> {
        let Some(GpuCollateral::Nvidia {
            request_payload,
            attestation_jwt,
            trusted_jwks,
        }) = self.collateral
        else {
            return Err(invalid(
                "collateral.gpu",
                "missing NVIDIA verification collateral",
            ));
        };
        if request_payload != payload {
            return Err(invalid(
                "collateral.gpu",
                "mismatched NVIDIA request payload",
            ));
        }
        let jwks = serde_json::from_value(trusted_jwks.clone()).map_err(|_| {
            VerificationError::NrasResponseInvalid {
                reason: "invalid_jwks",
            }
        })?;
        crate::nvidia::verify_nras_jwt(
            attestation_jwt,
            &jwks,
            &crate::util::require_hex_length(self.nonce, 32)
                .map_err(|_| invalid("nonce", "expected 32 bytes"))?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dstack::{Evidence, Prepared};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn supplied_snp_collateral_verifies_both_certificate_sources_without_kds() {
        let detached = include_bytes!("dstack/fixtures/turin.scale").as_slice();
        let embedded = include_bytes!("../../test-fixtures/turin-with-chain.scale").as_slice();
        let crl = include_bytes!("dstack/fixtures/turin.crl").to_vec();
        let chain = include_bytes!("snp/turin-ask.der").to_vec();
        let vcek = include_bytes!("dstack/fixtures/turin-vcek.pem").to_vec();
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
