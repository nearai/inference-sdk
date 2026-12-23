use crate::{
    session::Session, verify_gateway_response, verify_model_response, CompletionSignature,
    CompletionSignatureKind, InferenceError, SigningAlgo, VerificationError,
    VerifiedGatewayAttestation, VerifiedModelAttestation,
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
    /// Every verified Gateway model report sharing this response's signer.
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

/// The verified session for this attempt, independent of future key rotation or refreshes.
pub(crate) struct ReceiptBinding {
    pub request: Vec<u8>,
    pub session: Arc<Session>,
    pub algo: SigningAlgo,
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
        let binding = &self.binding;
        let signature = binding
            .session
            .api
            .fetch_completion_signature(&id, Some(binding.algo))
            .await?;
        if signature.signer.signing_algo != binding.algo {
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
                let gateway = &binding.session.gateway;
                verify_gateway_response(&binding.request, &self.response, &signature, gateway)?;
                VerifiedCompletionAttestation::Gateway(gateway.clone())
            }
            CompletionSignatureKind::ProviderTee => {
                let selected = binding
                    .session
                    .selected_model()
                    .filter(|_| !matches!(binding.policy, SignerPolicy::GatewayOnly))
                    .ok_or(VerificationError::SignatureKindMismatch {
                        expected: CompletionSignatureKind::Gateway,
                        actual: signature.kind,
                    })?;
                verify_model_response(&binding.request, &self.response, &signature, selected)?;
                attestations = crate::find_model_attestations_for_signature(
                    &binding.session.models,
                    &signature,
                )?
                .into_iter()
                .cloned()
                .collect();
                #[allow(deprecated)]
                let representative = VerifiedCompletionAttestation::Model(selected.clone());
                representative
            }
        };
        Ok(VerifiedCompletionResult {
            id,
            signature,
            attestation,
            attestations,
        })
    }
}
