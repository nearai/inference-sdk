use std::{
    collections::VecDeque,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const TTL: Duration = Duration::from_secs(30);
const CAPACITY: usize = 64;

type Slot<V> = Arc<tokio::sync::Mutex<Option<(Instant, Arc<V>)>>>;

pub(crate) struct VerifiedCache<K, V> {
    entries: Mutex<VecDeque<(K, Slot<V>)>>,
}

impl<K, V> std::fmt::Debug for VerifiedCache<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCache").finish_non_exhaustive()
    }
}

impl<K: Eq, V> VerifiedCache<K, V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) async fn verify<R, E>(
        &self,
        key: K,
        load: impl Future<Output = Result<V, E>>,
        verify: impl FnOnce(&V) -> Result<R, E>,
    ) -> Result<R, E> {
        let slot = {
            let mut entries = self.entries.lock().unwrap();
            if let Some((_, slot)) = entries.iter().find(|(k, _)| *k == key) {
                slot.clone()
            } else {
                if entries.len() >= CAPACITY {
                    entries.pop_front();
                }
                let slot = Slot::default();
                entries.push_back((key, slot.clone()));
                slot
            }
        };
        // Only the first verifier for a key waits on I/O while holding its lock.
        let mut entry = slot.lock().await;
        if let Some((at, value)) = entry.as_ref() {
            if at.elapsed() < TTL {
                let value = value.clone();
                drop(entry);
                return verify(&value);
            }
        }
        let value = load.await?;
        let at = Instant::now();
        let result = verify(&value)?;
        *entry = Some((at, Arc::new(value)));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_verified_inputs_are_reused_and_hits_do_not_extend_expiry() {
        let cache = VerifiedCache::new();
        let check = |key, value| {
            cache.verify(key, std::future::ready(Ok(value)), |v: &u8| {
                if *v == 0 {
                    Err(())
                } else {
                    Ok(*v)
                }
            })
        };
        assert_eq!(check("a", 0).await, Err(()));
        assert_eq!(check("a", 1).await, Ok(1));
        assert_eq!(check("b", 2).await, Ok(2));
        tokio::time::advance(Duration::from_secs(29)).await;
        assert_eq!(check("a", 2).await, Ok(1));
        assert_eq!(
            cache
                .verify("a", std::future::ready(Ok(2)), |_| Err::<(), _>(()))
                .await,
            Err(())
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(check("a", 2).await, Ok(2));
    }
}
