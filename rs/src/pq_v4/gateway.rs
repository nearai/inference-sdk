use super::{invalid, verify_signature, MlDsa65, MlDsa87, Profile, VerificationError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

#[derive(serde::Deserialize)]
struct QuoteEvidence {
    intel_quote: String,
    event_log: crate::AttestationEventLog,
    info: crate::cloud_api::WireInfo,
    report_data: Option<String>,
}

/// A gateway verification key bound to an authenticated quote.
pub struct GatewayKey {
    profile: Profile,
    public: Vec<u8>,
    address: String,
}

impl Profile {
    /// Authenticate Gateway evidence and deployment before returning the receipt key.
    pub async fn verify_gateway_attestation(
        self,
        report: &Value,
        nonce: &[u8; 32],
        tls: Option<&[u8; 32]>,
        options: &crate::GatewayVerificationOptions,
    ) -> Result<GatewayKey, VerificationError> {
        let evidence: QuoteEvidence =
            serde_json::from_value(report.clone()).map_err(|_| invalid())?;
        let quote = crate::attestation::verify_tdx_quote_policy(
            &evidence.intel_quote,
            options.policy.as_ref(),
            options.tdx_quote.as_deref(),
        )
        .await?;
        let advertised = evidence.report_data.as_deref().ok_or_else(invalid)?;
        crate::bindings::verify_report_data_claim(Some(advertised), &quote.report_data)?;
        let key = self.verify_gateway_binding(report, nonce, tls, &quote.report_data)?;
        let app_compose = evidence.info.tcb_info.app_compose;
        crate::bindings::verify_app_compose_mrconfigid_binding(&app_compose, &quote.mr_config_id)?;
        let runtime_measurements =
            crate::event_log::verify_and_replay_rtmr3(&evidence.event_log, &quote.rt_mr3)?;
        let deployment = crate::MeasuredDeployment {
            app_compose,
            runtime_measurements,
            compose_manager: None,
        };
        crate::deployment_verifier::run_deployment_verifier(
            &deployment,
            options.deployment.as_deref(),
        )
        .await?;
        Ok(key)
    }

    /// Supply the selected gateway_attestation and report data extracted by
    /// a trusted quote verifier, never a digest copied from the JSON response.
    pub fn verify_gateway_binding(
        self,
        report: &Value,
        nonce: &[u8; 32],
        tls: Option<&[u8; 32]>,
        report_data: &[u8],
    ) -> Result<GatewayKey, VerificationError> {
        let public = hex::decode(report["signing_public_key"].as_str().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let size = match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        };
        let address = hex::encode(Sha512::digest(&public));
        if public.len() != size
            || report["signing_algo"] != self.name()
            || report["signing_address"] != address
            || report["request_nonce"] != hex::encode(nonce)
            || report["tls_cert_fingerprint"] != json!(tls.map(hex::encode))
        {
            return Err(invalid());
        }

        let mut hash = Sha512::new_with_prefix(b"nearai-gateway-key-v1\0");
        hash.update(self.name());
        hash.update([0]);
        hash.update(&public);
        hash.update([u8::from(tls.is_some())]);
        if let Some(fp) = tls {
            hash.update(fp);
        }
        hash.update(nonce);
        if hash.finalize().as_slice() != report_data {
            return Err(invalid());
        }
        Ok(GatewayKey {
            profile: self,
            public,
            address,
        })
    }
}

impl GatewayKey {
    /// Verify an explicitly requested gateway receipt against the original
    /// request and response body bytes, including SSE framing when streaming.
    pub fn verify_receipt(
        &self,
        id: &str,
        request: &[u8],
        response: &[u8],
        receipt: &Value,
    ) -> Result<(), VerificationError> {
        let text = json!([
            "nearai-gateway-receipt-v1",
            self.profile.name(),
            self.address,
            id,
            hex::encode(Sha256::digest(request)),
            hex::encode(Sha256::digest(response))
        ])
        .to_string();
        if receipt["signature_kind"] != "gateway"
            || receipt["signing_algo"] != self.profile.name()
            || receipt["signing_address"] != self.address
            || receipt["text"] != text
        {
            return Err(invalid());
        }

        let signature = hex::decode(receipt["signature"].as_str().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        match self.profile {
            Profile::MlDsa65 => verify_signature::<MlDsa65>(&self.public, &text, &signature),
            Profile::MlDsa87 => verify_signature::<MlDsa87>(&self.public, &text, &signature),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_receipts_are_bound_to_the_quote_id_and_body() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-gateway.json")).unwrap();
        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => Profile::MlDsa65,
                "ml-dsa-87" => Profile::MlDsa87,
                _ => panic!(),
            };
            let tls = case["tls"].as_str().map(|_| [3; 32]);
            let data = hex::decode(case["report_data"].as_str().unwrap()).unwrap();
            let report = &case["report"];
            let key = profile
                .verify_gateway_binding(report, &[7; 32], tls.as_ref(), &data)
                .unwrap();

            assert!(profile
                .verify_gateway_binding(report, &[7; 32], tls.as_ref(), &[0; 64])
                .is_err());
            let mut receipt = case["receipt"].clone();
            key.verify_receipt("id", &[1], &[2], &receipt).unwrap();
            assert!(key.verify_receipt("other", &[1], &[2], &receipt).is_err());
            assert!(key.verify_receipt("id", &[1], &[3], &receipt).is_err());
            receipt["signature_kind"] = json!("provider_tee");
            assert!(key.verify_receipt("id", &[1], &[2], &receipt).is_err());
        }
    }
}
