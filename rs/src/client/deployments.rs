//! Session cache and pending verifications owned by one client.
#[cfg(test)]
pub(crate) mod tests;
use crate::{
    deployment::{create_session, renew_gateway, select_model_index, Session},
    utils::errors::protocol,
    *,
};
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use rand::Rng;
use std::{collections::HashMap, sync::Arc, time::Instant};
use tokio::sync::Mutex;

pub(crate) struct Sessions {
    options: Arc<InferenceClientOptions>,
    state: Mutex<State>,
}

type PendingSession = WeakShared<BoxFuture<'static, Result<Arc<Session>, InferenceError>>>;

#[derive(Default)]
struct State {
    cached: HashMap<String, (Instant, Arc<Session>)>,
    pending: HashMap<String, PendingSession>,
}

impl Sessions {
    pub(crate) fn new(options: Arc<InferenceClientOptions>) -> Self {
        Self {
            options,
            state: Mutex::default(),
        }
    }

    async fn load_session(
        &self,
        model: &str,
        verify_options: VerifyOptions,
    ) -> Result<(Arc<Session>, bool), InferenceError> {
        crate::cloud_api::validate_model_id(model)?;
        let options = &self.options;
        let should_renew_gateway = options.signing_algo.pq_profile().is_some()
            && options.uses_ephemeral_model_key()
            && !options.gateway_verification.include_spki_fingerprint;
        let started = Instant::now();
        let mut joined = false;
        let future = {
            let mut state = self.state.lock().await;
            state.cached.retain(|_, (time, session)| {
                time.elapsed() < options.attestation_cache_ttl && session.check_pin().is_ok()
            });
            if !verify_options.force_refresh {
                if let Some((_, session)) = state.cached.get(model) {
                    let session = Arc::clone(session);
                    drop(state);
                    if should_renew_gateway {
                        return Ok((renew_gateway(options, &session).await?, true));
                    }
                    return Ok((session, true));
                }
            }
            state.pending.retain(|_, f| f.upgrade().is_some());
            if let Some(future) = state.pending.get(model).and_then(WeakShared::upgrade) {
                joined = true;
                future
            } else {
                let owned = model.to_owned();
                let options = self.options.clone();
                let future = async move { create_session(&owned, &options).await }
                    .boxed()
                    .shared();
                state
                    .pending
                    .insert(model.to_owned(), future.downgrade().expect("live future"));
                future
            }
        };
        let result = future.clone().await;
        let mut state = self.state.lock().await;
        if state
            .pending
            .get(model)
            .and_then(WeakShared::upgrade)
            .is_some_and(|f| f.ptr_eq(&future))
        {
            state.pending.remove(model);
            if let Ok(session) = &result {
                if !session.missing_route() && !options.attestation_cache_ttl.is_zero() {
                    state
                        .cached
                        .insert(model.to_owned(), (started, session.clone()));
                }
            }
        }
        drop(state);
        let session = result?;
        if should_renew_gateway && joined {
            return Ok((renew_gateway(options, &session).await?, false));
        }
        Ok((session, false))
    }

    pub(crate) async fn reject_key(&self, model: &str, session: &Arc<Session>) {
        let mut state = self.state.lock().await;
        let Some((_, cached)) = state.cached.get_mut(model) else {
            return;
        };
        // A refreshed Gateway may share exactly the same verified model challenge.
        if !cached
            .selected_model()
            .zip(session.selected_model())
            .is_some_and(|(a, b)| Arc::ptr_eq(&a.report, &b.report))
        {
            return;
        }
        let mut next = (**cached).clone();
        if let Some(key) = session
            .selected_model()
            .and_then(VerifiedModelAttestation::routing_pin)
        {
            next.retired_keys.push(key.clone());
        }
        next.selected_index =
            select_model_index(&next.models, &self.options, &next.retired_keys, |count| {
                rand::thread_rng().gen_range(0..count)
            });
        if next.selected_index.is_none() {
            state.cached.remove(model);
        } else {
            *cached = Arc::new(next);
        }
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
