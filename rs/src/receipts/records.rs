use super::verify::{CapturedResponse, ReceiptBinding};
use crate::{
    fetch_completion_signature, utils::errors::input, ApiError, CloudApiOptions,
    CompletionSignature, CompletionSignatureQuery, InferenceError, VerifiedCompletionResult,
    VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use bytes::Bytes;
use futures_util::{
    future::{BoxFuture, Shared},
    FutureExt,
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

/// Retain a single standalone inference call, including its internal retries.
/// Pass a fresh handle to each call. Verification can be repeated on the same handle.
#[derive(Default)]
pub struct ResponseReceipt {
    claimed: AtomicBool,
    record: Arc<OnceLock<Arc<Record>>>,
}

impl ResponseReceipt {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the response ID as soon as it is recorded, even while streaming.
    /// Until then, this returns [`ApiError::CompletionNotFound`].
    pub fn id(&self) -> Result<&str, ApiError> {
        Ok(&self.record.get().ok_or(ApiError::CompletionNotFound)?.id)
    }
}

/// Where to obtain the signature for standalone response verification.
#[derive(Clone, Copy)]
pub enum SignatureSource<'a> {
    /// Fetch the signature for this receipt with the Gateway's signing algorithm.
    Online(&'a CloudApiOptions),
    /// Use the supplied signature without any network requests.
    Offline(&'a CompletionSignature),
}

/// Supply a signature source and evidence authenticated by the caller.
#[derive(Clone, Copy)]
pub struct VerifyResponseOptions<'a> {
    pub signature: SignatureSource<'a>,
    pub gateway: &'a VerifiedGatewayAttestation,
    pub models: &'a [VerifiedModelAttestation],
}

/// Verify the exchange retained by a standalone inference call.
///
/// Before the response ID is registered, this returns `api.completion_not_found`.
/// Once registered, verification waits for the complete body. Finish reading
/// the stream first if the same task is responsible for consuming it.
/// Online verification fetches a fresh signature on each call. For offline
/// verification, supply a signature collected earlier with
/// [`ResponseReceipt::id`] and [`fetch_completion_signature`].
pub async fn verify_response(
    receipt: &ResponseReceipt,
    options: VerifyResponseOptions<'_>,
) -> Result<VerifiedCompletionResult, InferenceError> {
    let record = receipt.record.get().ok_or(ApiError::CompletionNotFound)?;
    let state = record.ready().await?;
    let captured = match &*state.lock().unwrap() {
        RecordState::Pending { captured, .. } => captured.clone(),
        RecordState::Settled(_) => unreachable!("only client receipts cache results"),
    };
    let signature = match options.signature {
        SignatureSource::Online(connection) => {
            fetch_completion_signature(
                connection,
                CompletionSignatureQuery {
                    completion_id: &record.id,
                    signing_algo: Some(options.gateway.evidence.signer.signing_algo),
                },
            )
            .await?
        }
        SignatureSource::Offline(signature) => signature.clone(),
    };
    captured.verify_signature(&record.id, signature, options.gateway, options.models)
}

#[derive(Clone)]
pub(crate) struct Receipts(Destination);

#[derive(Clone)]
enum Destination {
    Disabled,
    Standalone(Arc<OnceLock<Arc<Record>>>),
    Client(Arc<Mutex<Cache>>),
}

#[derive(Default)]
struct Cache {
    generation: u64,
    ttl: Duration,
    records: HashMap<String, Arc<Record>>,
    expiring: bool,
}

impl Receipts {
    pub(crate) async fn verify(
        &self,
        id: &str,
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        self.get(id)?.verify().await
    }

    pub(crate) fn register(
        &self,
        id: &str,
        generation: u64,
        binding: ReceiptBinding,
        response: Bytes,
    ) -> Result<(), InferenceError> {
        if let Some(record) = self.reserve(id, generation)? {
            record.finish(Ok(CapturedResponse { binding, response }));
        }
        Ok(())
    }

    pub(crate) fn new(ttl: Duration) -> Self {
        if ttl.is_zero() {
            return Self(Destination::Disabled);
        }
        Self(Destination::Client(Arc::new(Mutex::new(Cache {
            ttl,
            ..Default::default()
        }))))
    }

    pub(crate) fn standalone(receipt: Option<&ResponseReceipt>) -> Result<Self, InferenceError> {
        let Some(receipt) = receipt else {
            return Ok(Self(Destination::Disabled));
        };
        if receipt.claimed.swap(true, Ordering::Relaxed) {
            return Err(input("receipt", "expected a fresh ResponseReceipt").into());
        }
        Ok(Self(Destination::Standalone(receipt.record.clone())))
    }

    pub(crate) fn generation(&self) -> u64 {
        match &self.0 {
            Destination::Client(cache) => cache.lock().unwrap().generation,
            _ => 0,
        }
    }

    pub(crate) fn clear(&self) {
        if let Destination::Client(cache) = &self.0 {
            let mut cache = cache.lock().unwrap();
            cache.generation = cache.generation.wrapping_add(1);
            cache.records.clear();
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        !matches!(self.0, Destination::Disabled)
    }

    // The first ID reserves the slot before the event is visible. A later body
    // failure belongs to that ID and must never trigger a signature lookup.
    pub(super) fn reserve(
        &self,
        id: &str,
        generation: u64,
    ) -> Result<Option<Arc<Record>>, ApiError> {
        match &self.0 {
            Destination::Disabled => Ok(None),
            Destination::Standalone(slot) => {
                let record = Record::new(id, Weak::new());
                slot.set(record.clone())
                    .map_err(|_| ApiError::DuplicateCompletionId)?;
                Ok(Some(record))
            }
            Destination::Client(cache) => {
                let mut state = cache.lock().unwrap();
                if state.generation != generation {
                    return Ok(None);
                }
                if state.records.get(id).is_some_and(|r| !r.expired(state.ttl)) {
                    return Err(ApiError::DuplicateCompletionId);
                }
                let record = Record::new(id, Arc::downgrade(cache));
                state.records.insert(id.to_owned(), record.clone());
                Ok(Some(record))
            }
        }
    }

    fn get(&self, id: &str) -> Result<Arc<Record>, ApiError> {
        let Destination::Client(cache) = &self.0 else {
            return Err(ApiError::CompletionNotFound);
        };
        let mut state = cache.lock().unwrap();
        let record = state.records.get(id).ok_or(ApiError::CompletionNotFound)?;
        if record.expired(state.ttl) {
            state.records.remove(id);
            return Err(ApiError::CompletionNotFound);
        }
        Ok(record.clone())
    }
}

// At most one timer per cache. A sleeping timer cannot keep the client, its
// connections, or a cleared record alive. Lookups also check expiry directly.
fn schedule_expiry(cache: &Weak<Mutex<Cache>>) {
    let Some(owner) = cache.upgrade() else { return };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let mut state = owner.lock().unwrap();
    if state.expiring || state.records.is_empty() {
        return;
    }
    state.expiring = true;
    let mut delay = state.ttl;
    let cache = cache.clone();
    runtime.spawn(async move {
        loop {
            tokio::time::sleep(delay).await;
            let Some(owner) = cache.upgrade() else { return };
            let mut state = owner.lock().unwrap();
            let ttl = state.ttl;
            let mut next = None;
            state.records.retain(|_, record| {
                let Some(body) = record.finished.get() else {
                    return true;
                };
                let left = ttl.saturating_sub(body.at.elapsed());
                if left.is_zero() {
                    return false;
                }
                next = Some(left.min(next.unwrap_or(ttl)));
                true
            });
            let Some(remaining) = next else {
                state.expiring = false;
                return;
            };
            delay = remaining;
        }
    });
}

type ReceiptFuture = Shared<BoxFuture<'static, Result<VerifiedCompletionResult, InferenceError>>>;

pub(super) struct Record {
    id: String,
    cache: Weak<Mutex<Cache>>,
    ready: Notify,
    finished: OnceLock<Finished>,
}

struct Finished {
    at: Instant,
    state: Result<Mutex<RecordState>, InferenceError>,
}

enum RecordState {
    Pending {
        captured: Arc<CapturedResponse>,
        lookup: Option<ReceiptFuture>,
    },
    Settled(ReceiptFuture),
}

impl RecordState {
    fn lookup(&mut self, id: &str) -> ReceiptFuture {
        match self {
            Self::Pending { captured, lookup } => lookup
                .get_or_insert_with(|| captured.clone().verify(id.to_owned()).boxed().shared())
                .clone(),
            Self::Settled(result) => result.clone(),
        }
    }

    fn complete(
        &mut self,
        attempt: ReceiptFuture,
        result: &Result<VerifiedCompletionResult, InferenceError>,
    ) {
        let Self::Pending { lookup, .. } = self else {
            return;
        };
        // A late waiter for an earlier failure must not reset a newer attempt.
        if !lookup
            .as_ref()
            .is_some_and(|current| current.ptr_eq(&attempt))
        {
            return;
        }
        match result {
            Err(InferenceError::Api(ApiError::CompletionSignatureUnavailable { .. })) => {
                *lookup = None
            }
            Err(error) if error.retryable() => *lookup = None,
            _ => *self = Self::Settled(attempt),
        }
    }
}

impl Record {
    fn new(id: &str, cache: Weak<Mutex<Cache>>) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_owned(),
            cache,
            ready: Notify::new(),
            finished: OnceLock::new(),
        })
    }

    fn expired(&self, ttl: Duration) -> bool {
        self.finished
            .get()
            .is_some_and(|body| body.at.elapsed() >= ttl)
    }

    pub(super) fn finish(&self, body: Result<CapturedResponse, InferenceError>) {
        let state = body.map(|capture| {
            Mutex::new(RecordState::Pending {
                captured: Arc::new(capture),
                lookup: None,
            })
        });
        if self
            .finished
            .set(Finished {
                at: Instant::now(),
                state,
            })
            .is_ok()
        {
            self.ready.notify_waiters();
            schedule_expiry(&self.cache);
        }
    }

    async fn ready(&self) -> Result<&Mutex<RecordState>, InferenceError> {
        // Subscribe first, so finishing between the check and await cannot lose a wakeup.
        let ready = self.ready.notified();
        if self.finished.get().is_none() {
            ready.await;
        }
        let body = self
            .finished
            .get()
            .expect("body settled before notification");
        body.state.as_ref().map_err(Clone::clone)
    }

    async fn verify(&self) -> Result<VerifiedCompletionResult, InferenceError> {
        let state = self.ready().await?;
        let attempt = state.lock().unwrap().lookup(&self.id);
        let result = attempt.clone().await;
        state.lock().unwrap().complete(attempt, &result);
        result
    }
}
