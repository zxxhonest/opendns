use super::entry::unix_now_secs;
use crate::dns::handler::AppState;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Semaphore};

/// Periodically scans the cache for hot entries approaching expiration and refreshes them
/// proactively in the background so home clients experience near-zero cache misses.
pub fn spawn_prefetch_loop(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let rt = state.runtime.load();
                    let cfg = rt.config.cache.clone();
                    if !cfg.prefetch {
                        continue;
                    }

                    let now = unix_now_secs();
                    let candidates = state.cache.collect_prefetch_candidates(now, &cfg, 64);
                    if candidates.is_empty() {
                        continue;
                    }

                    let sem = Arc::new(Semaphore::new(cfg.prefetch_max_concurrency.max(1)));
                    for key in candidates {
                        if state.cache.is_in_flight(&key) {
                            continue;
                        }
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            break;
                        };
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if st.refresh_key_background(&key).await.is_ok() {
                                st.metrics.record_prefetch_refresh();
                            }
                        });
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    });
}
