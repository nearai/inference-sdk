//! Per-model sessions and pending lookups shared by one client's request handles.
mod candidates;
mod deployment;
mod gateway;
#[cfg(test)]
pub(crate) mod tests;

use candidates::select_model_index;
pub use deployment::{AttestationVerificationResult, DeploymentEvidence};
use gateway::create_session;
pub(crate) use gateway::Session;

use crate::{cloud_api::CloudApiClient, utils::errors::protocol, *};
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
        let future = {
            let mut state = self.state.lock().await;
            state
                .cached
                .retain(|_, (time, _)| time.elapsed() < options.attestation_cache_ttl);
            if !verify_options.force_refresh {
                if let Some((_, session)) = state.cached.get(model) {
                    return Ok((session.clone(), true));
                }
            }
            state.pending.retain(|_, f| f.upgrade().is_some());
            if let Some(future) = state.pending.get(model).and_then(WeakShared::upgrade) {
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
                        .insert(model.to_owned(), (Instant::now(), session.clone()));
                }
            }
        }
        result.map(|s| (s, false))
    }

    pub(crate) async fn reject_key(&self, model: &str, session: &Arc<Session>) {
        let mut state = self.state.lock().await;
        let Some((_, cached)) = state.cached.get_mut(model) else {
            return;
        };
        if !Arc::ptr_eq(cached, session) {
            return;
        }
        let mut next = (**session).clone();
        if let Some(key) = session.model_key() {
            next.retired_keys.push(key.public_key);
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
