use super::*;

impl VerifiedModelAttestation {
    pub(super) fn routing_pin(&self) -> Option<&String> {
        self.model_key_id
            .as_ref()
            .or(self.signing_public_key.as_ref())
    }
}

pub(super) fn select_model_index(
    models: &[VerifiedModelAttestation],
    options: &InferenceClientOptions,
    retired_keys: &[String],
    choose: impl FnOnce(usize) -> usize,
) -> Option<usize> {
    let mut eligible = models.iter().enumerate().filter_map(|(index, report)| {
        let key = report.routing_pin()?;
        (report.evidence.signer.signing_algo == options.signing_algo && !retired_keys.contains(key))
            .then_some(index)
    });
    if !options.uses_ephemeral_model_key() {
        return eligible.next();
    }
    let candidates: Vec<_> = eligible.collect();
    match candidates.as_slice() {
        [] => None,
        [only] => Some(*only),
        _ => Some(candidates[choose(candidates.len())]),
    }
}

pub(super) fn route_for(
    models: &[VerifiedModelAttestation],
    options: &InferenceClientOptions,
) -> Result<Option<usize>, InferenceError> {
    if models.is_empty() {
        return Ok(None);
    }
    let selected = select_model_index(models, options, &[], |count| {
        rand::thread_rng().gen_range(0..count)
    });
    // Messages still requires evidence for the requested algorithm, but never pins a route.
    if selected.is_none()
        && !models
            .iter()
            .any(|m| m.evidence.signer.signing_algo == options.signing_algo)
    {
        return Err(protocol(
            "e2ee.model_public_key_required",
            "no matching verified model public key",
        )
        .into());
    }
    Ok(selected)
}

pub(super) async fn collect_models(
    model: &str,
    api: &CloudApiClient,
    options: &InferenceClientOptions,
    models: &mut Vec<VerifiedModelAttestation>,
) -> Result<(), InferenceError> {
    let pq = options.signing_algo.pq_profile().is_some();
    if pq && !options.uses_ephemeral_model_key() {
        return Ok(());
    }
    if !pq && !supports_near_model_attestation(&api.fetch_model_capabilities(model).await?) {
        if options.requires_model() {
            return Err(protocol(
                "policy.model_attestation_required",
                "model does not support NEAR attestation",
            )
            .into());
        }
        return Ok(());
    }
    let ephemeral = options.uses_ephemeral_model_key();
    let fetched = api
        .fetch_model_attestations_in_mode(model, Some(options.signing_algo), None, ephemeral)
        .await?;
    if fetched.attestations.is_empty() {
        return Err(protocol(
            "policy.model_attestation_required",
            "no model reports returned",
        )
        .into());
    }
    let settings = &options.model_verification;
    let policy = settings.policy.as_ref().map(|p| ModelAttestationPolicy {
        accepted_tcb_statuses: p.accepted_tcb_statuses.clone(),
        gpu_evidence: p.gpu_evidence,
    });
    let verify_candidate = async |attestation: &ModelAttestation| {
        let report = verify_model_attestation(
            attestation,
            &fetched.client_binding,
            policy.as_ref(),
            settings.verifiers(),
        )
        .await?;
        options
            .check_deployment(model, &report.evidence.deployment)
            .await
            .map_err(VerificationError::deployment_rejected)?;
        Ok::<_, VerificationError>(report)
    };

    let mut first_error = None;
    for attestation in &fetched.attestations {
        match verify_candidate(attestation).await {
            Ok(report) => models.push(report),
            Err(error) if ephemeral => {
                first_error.get_or_insert(error);
            }
            Err(error) => return Err(error.into()),
        }
    }
    if models.is_empty() {
        if let Some(error) = first_error {
            return Err(error.into());
        }
    }
    Ok(())
}
