use super::{
    build_cloud_api_headers, get_cloud_api_response, invalid_base_url, read_response,
    CloudApiClient, CloudApiOptions,
};
use crate::transport::retry::{Attempt, RetryDelay};
use crate::{
    boundaries::cloud_api::signature, utils::errors::invalid_api_input, ApiError, ApiResource,
    CompletionSignature, SigningAlgo,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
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
        let url = self.signature_url(completion_id, signing_algo)?;
        let response = get_cloud_api_response(
            self,
            url,
            ApiResource::CompletionSignature,
            None,
            false,
            true,
            signing_algo,
        )
        .await?;
        signature(&response.body)
    }

    fn signature_url(
        &self,
        completion_id: &str,
        signing_algo: Option<SigningAlgo>,
    ) -> Result<reqwest::Url, ApiError> {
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
        Ok(url)
    }

    // The model receipt may be pending after the response has completed.
    // Keep a single budget for both HTTP failures and pending 2xx responses.
    pub(crate) async fn fetch_model_receipt(
        &self,
        id: &str,
        algo: SigningAlgo,
        pin_failed: Option<&AtomicBool>,
    ) -> Result<CompletionSignature, crate::InferenceError> {
        let url = self.signature_url(id, Some(algo))?;
        let headers = build_cloud_api_headers(self, true, None)?;
        let check_pin = || {
            if pin_failed.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Err(crate::VerificationError::SpkiFingerprintMismatch);
            }
            Ok(())
        };
        for index in 1..=3 {
            check_pin()?;
            let mut attempt = Attempt::default();
            let result = read_response(
                self.client.get(url.clone()).headers(headers.clone()),
                ApiResource::CompletionSignature,
                false,
                &mut attempt,
                true,
            )
            .await;
            check_pin()?;
            let delay = match result {
                Ok(response) => match signature(&response.body) {
                    Err(ApiError::CompletionSignatureUnavailable { .. })
                        if response.retry_delay.is_some() =>
                    {
                        response.retry_delay
                    }
                    result => return Ok(result?),
                },
                Err(ApiError::HttpStatus {
                    status: 404 | 408 | 429 | 500 | 502 | 503 | 504,
                    retryable: true,
                    ..
                }) => attempt.delay,
                Err(ApiError::Transport { .. }) if attempt.delay.is_some() => attempt.delay,
                Err(error) => return Err(error.into()),
            };
            if index == 3 {
                break;
            }
            let wait = match delay {
                Some(RetryDelay::After(delay)) => delay,
                Some(RetryDelay::Backoff) => Duration::from_millis(50 * index),
                None => break,
            };
            tokio::time::sleep(wait).await;
        }
        Err(ApiError::model_receipt_unavailable().into())
    }
}
