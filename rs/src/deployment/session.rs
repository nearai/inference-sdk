use super::models::{collect_models, route_for};
use super::*;
use crate::transport::{ordinary_client, Transport};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub(crate) struct Session {
    pub pin_failed: Arc<std::sync::atomic::AtomicBool>,
    pub retired_keys: Vec<String>,
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub selected_index: Option<usize>,
    pub verified_at: u64,
    pub transport: Transport,
    pub api: CloudApiClient,
    pub ohttp_key_config: Option<Vec<u8>>,
}

impl Session {
    pub(crate) fn check_pin(&self) -> Result<(), VerificationError> {
        if self.pin_failed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(VerificationError::SpkiFingerprintMismatch);
        }
        Ok(())
    }

    pub(crate) fn missing_route(&self) -> bool {
        !self.models.is_empty() && self.selected_index.is_none()
    }

    pub(crate) fn selected_model(&self) -> Option<&VerifiedModelAttestation> {
        self.models.get(self.selected_index?)
    }

    pub(crate) fn model_key(&self) -> Option<ModelKey> {
        self.selected_model().and_then(ModelKey::from_report)
    }

    pub(crate) fn visible_models(&self) -> &[VerifiedModelAttestation] {
        if self
            .gateway
            .evidence
            .signer
            .signing_algo
            .pq_profile()
            .is_some()
        {
            self.selected_model()
                .map(std::slice::from_ref)
                .unwrap_or_default()
        } else {
            &self.models
        }
    }
}

async fn gateway_session(options: &InferenceClientOptions) -> Result<Session, InferenceError> {
    let api = options.api_client()?;
    let fetched = api
        .fetch_gateway_attestation(GatewayAttestationFetchOptions {
            signing_algo: Some(options.signing_algo),
            include_spki_fingerprint: options.gateway_verification.include_spki_fingerprint,
        })
        .await?;
    let gateway = authenticate_gateway(&fetched, options).await?;
    let pin_failed = Arc::default();
    let client = match &gateway.tls_binding {
        GatewayTlsBinding::Attested { spki_fingerprint } => crate::transport::monitored_client(
            std::slice::from_ref(spki_fingerprint),
            Arc::clone(&pin_failed),
        )?,
        GatewayTlsBinding::None if options.gateway_verification.include_spki_fingerprint => {
            return Err(VerificationError::SpkiFingerprintRequired.into())
        }
        GatewayTlsBinding::None => ordinary_client()?,
    };
    let api = api.with_http_client(client.clone());
    let (transport, ohttp_key_config) = if options.ohttp {
        let (transport, config) =
            connect_ohttp(&fetched, &gateway, options, client).map_err(|error| {
                DeploymentEvidence {
                    gateway: gateway.clone(),
                    models: Vec::new(),
                    verified_at: verified_at(),
                }
                .failure(error)
            })?;
        (Transport::Ohttp(transport), Some(config))
    } else {
        (Transport::Http(client), None)
    };
    Ok(Session {
        pin_failed,
        retired_keys: Vec::new(),
        gateway,
        models: Vec::new(),
        selected_index: None,
        verified_at: verified_at(),
        transport,
        api,
        ohttp_key_config,
    })
}

pub(crate) async fn create_session(
    model: &str,
    options: &InferenceClientOptions,
) -> Result<Arc<Session>, InferenceError> {
    let mut session = gateway_session(options).await?;
    let selection = collect_models(model, &session.api, options, &mut session.models)
        .await
        .and_then(|()| route_for(&session.models, options));
    session.check_pin()?;
    session.verified_at = verified_at();
    match selection {
        Ok(index) => session.selected_index = index,
        Err(error) => {
            return Err(DeploymentEvidence {
                gateway: session.gateway,
                models: session.models,
                verified_at: session.verified_at,
            }
            .failure(error))
        }
    }
    Ok(Arc::new(session))
}

// Refresh only the unpinned Gateway. The model challenge and its expiry stay unchanged.
pub(crate) async fn renew_gateway(
    options: &InferenceClientOptions,
    cached: &Session,
) -> Result<Arc<Session>, InferenceError> {
    let mut session = gateway_session(options).await?;
    session.models.clone_from(&cached.models);
    session.selected_index = cached.selected_index;
    session.retired_keys.clone_from(&cached.retired_keys);
    session.verified_at = cached.verified_at;
    Ok(Arc::new(session))
}

async fn authenticate_gateway(
    fetched: &FetchedGatewayAttestation,
    options: &InferenceClientOptions,
) -> Result<VerifiedGatewayAttestation, VerificationError> {
    let settings = &options.gateway_verification;
    let policy = settings.policy.as_ref().map(|p| GatewayAttestationPolicy {
        accepted_tcb_statuses: p.accepted_tcb_statuses.clone(),
    });
    let gateway = verify_gateway_attestation(
        &fetched.attestation,
        &fetched.client_binding,
        policy.as_ref(),
        settings.verifiers(),
    )
    .await?;
    if gateway.evidence.signer.signing_algo != options.signing_algo {
        return Err(VerificationError::SignatureSignerMismatch);
    }
    if let Some(check) = settings.policy.as_ref().and_then(|p| p.deployment.as_ref()) {
        check
            .verify(&gateway.evidence.deployment)
            .await
            .map_err(VerificationError::deployment_rejected)?;
    }
    Ok(gateway)
}

fn connect_ohttp(
    fetched: &FetchedGatewayAttestation,
    gateway: &VerifiedGatewayAttestation,
    options: &InferenceClientOptions,
    client: reqwest::Client,
) -> Result<(OhttpClient, Vec<u8>), InferenceError> {
    let raw = fetched.ohttp_attestation.as_ref().ok_or_else(|| {
        protocol(
            "ohttp.attestation_required",
            "Gateway omitted OHTTP evidence",
        )
    })?;
    let config = verify_ohttp_key_config(raw, &gateway.evidence.signer)?;
    let transport = create_ohttp_client(
        &config,
        &options.base_url,
        client,
        options.headers.keys().map(|k| k.to_string()).collect(),
    )?;
    Ok((transport, config))
}

fn verified_at() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
