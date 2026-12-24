use crate::{
    find_model_attestations_for_signature, session::Session, verify_gateway_response,
    verify_model_response, CompletionSignature, CompletionSignatureKind, E2eeModelKey,
    InferenceError, VerificationError, VerifiedGatewayAttestation, VerifiedModelAttestation,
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

pub(crate) enum SignerPolicy {
    GatewayOnly,
    GatewayOrModel,
    ModelOnly,
}

/// Bind the exact attempt. Only client receipts retain a session for signature lookup.
pub(crate) struct ReceiptBinding {
    pub request: Vec<u8>,
    pub session: Option<Arc<Session>>,
    pub model_key: Option<E2eeModelKey>,
    pub policy: SignerPolicy,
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
        let signature = session
            .api
            .fetch_completion_signature(&id, Some(session.gateway.evidence.signer.signing_algo))
            .await?;
        self.verify_signature(&id, signature, &session.gateway, &session.models)
    }

    pub(super) fn verify_signature(
        &self,
        id: &str,
        signature: CompletionSignature,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        let binding = &self.binding;
        if signature.signer.signing_algo != gateway.evidence.signer.signing_algo {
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
                verify_gateway_response(&binding.request, &self.response, &signature, gateway)?;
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
                    let ephemeral = matches!(binding.policy, SignerPolicy::ModelOnly);
                    matches = models
                        .iter()
                        .filter(|model| {
                            model.evidence.signer.signing_algo == key.signing_algo
                                && model.signing_public_key.as_ref() == Some(&key.public_key)
                                && model.report.key_mode.as_deref()
                                    == ephemeral.then_some("ephemeral")
                        })
                        .collect();
                    matches.first().copied()
                } else {
                    matches = find_model_attestations_for_signature(models, &signature)?;
                    matches.first().copied()
                }
                .ok_or(VerificationError::SignatureSignerMismatch)?;
                verify_model_response(&binding.request, &self.response, &signature, selected)?;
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
