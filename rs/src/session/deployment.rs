use super::*;

#[derive(Clone, Debug)]
pub struct AttestationVerificationResult {
    /// Model key selected from the verified reports for this deployment.
    pub model_key: Option<ModelKey>,
    /// Authenticated Gateway key configuration when OHTTP was requested.
    pub ohttp_key_config: Option<Vec<u8>>,
    pub golden_measurements: Option<GoldenMeasurementsResult>,
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub verified_at: u64,
}

/// Authenticated reports available to the caller when a later deployment check fails.
#[derive(Clone, Debug)]
pub struct DeploymentEvidence {
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub verified_at: u64,
}

impl DeploymentEvidence {
    pub(super) fn failure(self, error: impl Into<InferenceError>) -> InferenceError {
        InferenceError::DeploymentVerification {
            source: Box::new(error.into()),
            partial: Arc::new(self),
        }
    }
}

impl Session {
    async fn check_golden(
        &self,
        verifier: &dyn GoldenMeasurementsVerifier,
        options: GoldenVerificationOptions,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        verify_golden_measurements_with_options(
            &self.gateway,
            self.visible_models(),
            Some(verifier),
            options,
        )
        .await
    }

    fn failure(&self, error: VerificationError) -> InferenceError {
        DeploymentEvidence {
            gateway: self.gateway.clone(),
            models: self.visible_models().to_vec(),
            verified_at: self.verified_at,
        }
        .failure(error)
    }
}

impl Sessions {
    pub(crate) async fn verify_deployment(
        &self,
        model: &str,
        options: VerifyOptions,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        let (session, golden_measurements) = self.verified_session(model, options, true).await?;
        Ok(AttestationVerificationResult {
            model_key: session.model_key(),
            ohttp_key_config: session.ohttp_key_config.clone(),
            gateway: session.gateway.clone(),
            models: session.visible_models().to_vec(),
            verified_at: session.verified_at,
            golden_measurements,
        })
    }

    pub(crate) async fn for_request(
        &self,
        model: &str,
        pin: bool,
    ) -> Result<Arc<Session>, InferenceError> {
        Ok(self
            .verified_session(model, VerifyOptions::default(), pin)
            .await?
            .0)
    }

    // A verifier may refresh its own catalog. Only the session owner can refresh reports.
    async fn verified_session(
        &self,
        model: &str,
        options: VerifyOptions,
        pin: bool,
    ) -> Result<(Arc<Session>, Option<GoldenMeasurementsResult>), InferenceError> {
        let load = async |options| {
            let (session, cached) = self.load_session(model, options).await?;
            if pin && session.missing_route() {
                return Err(session.failure(protocol(
                    "e2ee.model_public_key_required",
                    "no matching verified model public key",
                )));
            }
            Ok((session, cached))
        };
        let (mut session, cached) = load(options).await?;
        let Some(verifier) = self.options.golden_measurements.as_deref() else {
            return Ok((session, None));
        };
        let check = if options.force_refresh {
            GoldenVerificationOptions::refresh()
        } else {
            GoldenVerificationOptions::default()
        };
        let summary = match session.check_golden(verifier, check).await {
            Err(error) if cached && crate::golden::refresh_inputs(&error).attestations => {
                session = load(VerifyOptions {
                    force_refresh: true,
                })
                .await?
                .0;
                session
                    .check_golden(verifier, GoldenVerificationOptions::retry())
                    .await
            }
            result => result,
        }
        .map_err(|error| session.failure(error))?;
        Ok((session, Some(summary)))
    }
}
