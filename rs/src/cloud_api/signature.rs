use super::{get_cloud_api_response, invalid_base_url, CloudApiClient, CloudApiOptions};
use crate::{
    boundaries::cloud_api::signature, utils::errors::invalid_api_input, ApiError, ApiResource,
    CompletionSignature, SigningAlgo,
};

#[derive(Clone, Copy, Debug)]
pub struct CompletionSignatureQuery<'a> {
    pub completion_id: &'a str,
    pub signing_algo: Option<SigningAlgo>,
}

impl<'a> CompletionSignatureQuery<'a> {
    pub fn new(completion_id: &'a str) -> Self {
        Self {
            completion_id,
            signing_algo: None,
        }
    }
}

pub async fn fetch_completion_signature(
    options: &CloudApiOptions,
    query: CompletionSignatureQuery<'_>,
) -> Result<CompletionSignature, ApiError> {
    options
        .connect()?
        .fetch_completion_signature(query.completion_id, query.signing_algo)
        .await
}

impl CloudApiClient {
    /// Fetch a completion signature, optionally filtered by signing algorithm.
    ///
    /// A valid 2xx unavailable envelope becomes
    /// [`ApiError::CompletionSignatureUnavailable`]. A 404 remains a
    /// retryable HTTP error because the completion may not have reached its
    /// terminal state yet. It can also mean an inaccessible or unowned historical
    /// signature. Workspace-scoped lookup requires credentials from the completion's
    /// organization and workspace.
    pub async fn fetch_completion_signature(
        &self,
        completion_id: &str,
        signing_algo: Option<SigningAlgo>,
    ) -> Result<CompletionSignature, ApiError> {
        let response = self.signature_response(completion_id, signing_algo).await?;
        signature(&response.body)
    }

    async fn signature_response(
        &self,
        completion_id: &str,
        signing_algo: Option<SigningAlgo>,
    ) -> Result<super::CloudApiResponse, ApiError> {
        if matches!(completion_id, "" | "." | "..") {
            return Err(invalid_api_input(
                "completion_id",
                "unsupported_value",
                None,
                None,
            ));
        }
        let mut url = self.endpoint("signature")?;
        url.path_segments_mut()
            .map_err(|_| invalid_base_url())?
            .push(completion_id);
        if let Some(signing_algo) = signing_algo {
            url.query_pairs_mut()
                .append_pair("signing_algo", &signing_algo.to_string());
        }
        get_cloud_api_response(
            self,
            url,
            ApiResource::CompletionSignature,
            None,
            false,
            true,
            signing_algo,
        )
        .await
    }

    // The model receipt may be pending after the response has completed.
    // Keep a single budget for both HTTP failures and pending 2xx responses.
    pub(crate) async fn fetch_model_receipt(
        &self,
        id: &str,
        algo: SigningAlgo,
        pin_failed: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<CompletionSignature, crate::InferenceError> {
        let api = self.clone().with_retries(0);
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(50 * attempt)).await;
            }
            if pin_failed.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(crate::VerificationError::SpkiFingerprintMismatch.into());
            }
            let result = api.signature_response(id, Some(algo)).await;
            if pin_failed.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(crate::VerificationError::SpkiFingerprintMismatch.into());
            }
            let response = match result {
                Err(ApiError::HttpStatus {
                    status: 404 | 408 | 429 | 500 | 502 | 503 | 504,
                    retryable: true,
                    ..
                })
                | Err(ApiError::Transport { .. }) => continue,
                result => result?,
            };
            match signature(&response.body) {
                Err(ApiError::CompletionSignatureUnavailable { .. }) if response.allow_retry => {
                    continue
                }
                result => return Ok(result?),
            }
        }
        Err(ApiError::model_receipt_unavailable().into())
    }
}
