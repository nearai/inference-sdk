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
        let cloud_response = get_cloud_api_response(
            self,
            url,
            ApiResource::CompletionSignature,
            None,
            false,
            true,
        )
        .await?;
        signature(&cloud_response.body)
    }
}
