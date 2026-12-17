use crate::errors::VerificationError;
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const TTL: Duration = Duration::from_secs(30);
const CAPACITY: usize = 64;

pub(crate) struct Download<K, V> {
    pub(crate) key: K,
    pub(crate) value: V,
    pub(crate) expires: Instant,
}

impl<K, V> Download<K, V> {
    pub(crate) fn new(key: K, value: V) -> Arc<Self> {
        Arc::new(Self {
            key,
            value,
            expires: Instant::now() + TTL,
        })
    }
}

type Entry<K, V> = Arc<Download<K, V>>;
type ResultEntry<K, V> = Result<Entry<K, V>, VerificationError>;
type Flight<K, V> = WeakShared<BoxFuture<'static, ResultEntry<K, V>>>;

type Pending<K, V> = (tokio::runtime::Id, K, Flight<K, V>);

pub(crate) struct VerifiedCache<K, V> {
    entries: Mutex<Vec<Entry<K, V>>>,
    pending: Mutex<Vec<Pending<K, V>>>,
}

impl<K, V> std::fmt::Debug for VerifiedCache<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCache").finish_non_exhaustive()
    }
}

impl<K: Eq + Clone + Send + Sync + 'static, V: Send + Sync + 'static> VerifiedCache<K, V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            pending: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn peek(&self, key: &K) -> Option<Entry<K, V>> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .find(|e| &e.key == key && e.expires > Instant::now())
            .cloned()
    }

    pub(crate) fn evict(&self, entry: &Entry<K, V>) {
        self.entries
            .lock()
            .unwrap()
            .retain(|e| !Arc::ptr_eq(e, entry));
    }

    pub(crate) fn remember(&self, entry: Entry<K, V>) {
        let mut cache = self.entries.lock().unwrap();
        let now = Instant::now();
        cache.retain(|e| e.expires > now);
        if entry.expires <= now || cache.iter().any(|e| e.key == entry.key) {
            return;
        }
        if cache.len() >= CAPACITY {
            cache.remove(0);
        }
        cache.push(entry);
    }

    pub(crate) async fn get(
        &self,
        key: K,
        load: impl Future<Output = Result<V, VerificationError>> + Send + 'static,
    ) -> ResultEntry<K, V> {
        self.get_entry(
            key.clone(),
            async move { Ok(Download::new(key, load.await?)) },
        )
        .await
    }

    // Share the download (including failures) on one runtime. Each caller verifies separately.
    pub(crate) async fn get_entry(
        &self,
        key: K,
        load: impl Future<Output = ResultEntry<K, V>> + Send + 'static,
    ) -> ResultEntry<K, V> {
        let runtime = tokio::runtime::Handle::current().id();
        let flight = {
            let mut pending = self.pending.lock().unwrap();
            if let Some(hit) = self.peek(&key) {
                return Ok(hit);
            }
            pending.retain(|(_, _, f)| f.upgrade().is_some_and(|s| s.peek().is_none()));
            if let Some(active) = pending
                .iter()
                .find(|(id, k, _)| *id == runtime && *k == key)
                .and_then(|(_, _, f)| f.upgrade())
            {
                active
            } else {
                let flight = load.boxed().shared();
                pending.push((runtime, key, flight.downgrade().expect("live download")));
                flight
            }
        };
        flight.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_verified_inputs_are_reused_and_hits_do_not_extend_expiry() {
        let cache = VerifiedCache::new();
        let get = |value| cache.get("a", async move { Ok(value) });
        assert_eq!(get(0).await.unwrap().value, 0);
        let first = get(1).await.unwrap();
        assert_eq!(first.value, 1);
        cache.remember(first.clone());
        tokio::time::advance(Duration::from_secs(29)).await;
        let hit = get(2).await.unwrap();
        assert!(Arc::ptr_eq(&first, &hit));
        cache.remember(hit);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(get(2).await.unwrap().value, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_failures_are_shared_but_later_calls_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = VerifiedCache::<_, u8>::new();
        let get = || {
            let calls = calls.clone();
            cache.get("a", async move {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(5)).await;
                Err(VerificationError::QuoteCollateralUnavailable)
            })
        };
        let start = Instant::now();
        for result in futures_util::future::join_all((0..4).map(|_| get())).await {
            assert!(matches!(
                result,
                Err(VerificationError::QuoteCollateralUnavailable)
            ));
        }
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.get("a", async { Ok(7) }).await.unwrap().value, 7);
    }
}
