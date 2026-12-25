use crate::{
    deployment::Session, find_model_attestations_for_signature, verify_gateway_response,
    verify_model_response, CompletionSignature, CompletionSignatureKind, InferenceError, ModelKey,
    VerificationError, VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use bytes::Bytes;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub enum VerifiedCompletionAttestation {
    Gateway(VerifiedGatewayAttestation),
    /// Report used to select the request's model public key, retained for compatibility.
    #[deprecated(
        note = "Use VerifiedCompletionResult::attestations for all verified reports sharing the selected model signer."
    )]
    Model(VerifiedModelAttestation),
}
#[derive(Clone, Debug)]
pub struct VerifiedCompletionResult {
    pub id: String,
    pub signature: CompletionSignature,
    /// Gateway evidence or the deprecated single-model representative.
    /// For model receipts, use [`Self::attestations`].
    pub attestation: VerifiedCompletionAttestation,
    /// Verified model reports matching the response signer and any standalone routing pin.
    /// Empty for Gateway-signed receipts.
    pub attestations: Vec<VerifiedModelAttestation>,
}
impl VerifiedCompletionResult {
    pub fn signature_kind(&self) -> CompletionSignatureKind {
        self.signature.kind
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SignerPolicy {
    GatewayOnly,
    GatewayOrModel,
    ModelOnly,
}

/// Bind the exact attempt. Only client receipts retain a session for signature lookup.
pub(crate) struct ReceiptBinding {
    pub request: Vec<u8>,
    pub signing_algo: Option<crate::SigningAlgo>,
    pub context: Option<(&'static str, [u8; 16])>,
    pub session: Option<Arc<Session>>,
    pub model_key: Option<ModelKey>,
    pub policy: SignerPolicy,
}

impl ReceiptBinding {
    fn allows_algorithm(&self, algo: crate::SigningAlgo) -> bool {
        match self.signing_algo {
            Some(selected) => selected == algo,
            None => algo.pq_profile().is_none(),
        }
    }

    pub(super) fn is_encrypted_pq(&self) -> bool {
        self.context.is_some()
            && self
                .signing_algo
                .and_then(crate::SigningAlgo::pq_profile)
                .is_some()
    }
}

pub(super) struct CapturedResponse {
    pub(super) binding: ReceiptBinding,
    pub(super) response: Bytes,
}

impl CapturedResponse {
    pub(super) async fn verify(
        self: Arc<Self>,
        id: String,
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        let session = self.binding.session.as_ref().expect("client receipt");
        let signature = self.lookup(&session.api, &id, &session.gateway).await?;
        self.verify_signature(&id, signature, &session.gateway, session.visible_models())
    }

    pub(super) async fn lookup(
        &self,
        api: &crate::cloud_api::CloudApiClient,
        id: &str,
        gateway: &VerifiedGatewayAttestation,
    ) -> Result<CompletionSignature, InferenceError> {
        let algo = gateway.evidence.signer.signing_algo;
        if !self.binding.allows_algorithm(algo) {
            return Err(VerificationError::SignatureSignerMismatch.into());
        }
        if self.binding.is_encrypted_pq() {
            return api
                .fetch_model_receipt(
                    id,
                    algo,
                    self.binding.session.as_ref().map(|s| s.pin_failed.as_ref()),
                )
                .await;
        }
        Ok(api.fetch_completion_signature(id, Some(algo)).await?)
    }

    pub(super) fn verify_signature(
        &self,
        id: &str,
        signature: CompletionSignature,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        let binding = &self.binding;
        if signature.signer.signing_algo != gateway.evidence.signer.signing_algo
            || !binding.allows_algorithm(signature.signer.signing_algo)
        {
            return Err(VerificationError::SignatureSignerMismatch.into());
        }
        let mut attestations = Vec::new();
        let attestation = match signature.kind {
            CompletionSignatureKind::Gateway => {
                if matches!(binding.policy, SignerPolicy::ModelOnly) {
                    return Err(VerificationError::SignatureKindMismatch {
                        expected: CompletionSignatureKind::ProviderTee,
                        actual: signature.kind,
                    }
                    .into());
                }
                verify_gateway_response(
                    &binding.request,
                    &self.response,
                    (&signature, id),
                    gateway,
                )?;
                VerifiedCompletionAttestation::Gateway(gateway.clone())
            }
            CompletionSignatureKind::ProviderTee => {
                if matches!(binding.policy, SignerPolicy::GatewayOnly) || models.is_empty() {
                    return Err(VerificationError::SignatureKindMismatch {
                        expected: CompletionSignatureKind::Gateway,
                        actual: signature.kind,
                    }
                    .into());
                }
                let mut matches = Vec::new();
                let selected = if let Some(session) = &binding.session {
                    session.selected_model()
                } else if let Some(key) = &binding.model_key {
                    matches = models
                        .iter()
                        .filter(|model| key.matches_report(model))
                        .collect();
                    matches.first().copied()
                } else {
                    matches = find_model_attestations_for_signature(models, &signature)?;
                    matches.first().copied()
                }
                .ok_or(VerificationError::SignatureSignerMismatch)?;
                let receipt = match &binding.context {
                    Some((path, nonce)) => crate::ModelReceipt::from((&signature, *path, nonce)),
                    None => crate::ModelReceipt::from(&signature),
                };
                verify_model_response(&binding.request, &self.response, receipt, selected)?;
                if binding.session.is_some() {
                    matches = find_model_attestations_for_signature(models, &signature)?;
                }
                attestations = matches.into_iter().cloned().collect();
                #[allow(deprecated)]
                let representative = VerifiedCompletionAttestation::Model(selected.clone());
                representative
            }
        };
        Ok(VerifiedCompletionResult {
            id: id.to_owned(),
            signature,
            attestation,
            attestations,
        })
    }
}
