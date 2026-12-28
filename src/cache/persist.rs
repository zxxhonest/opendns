use super::entry::{unix_now_secs, CacheEntry, CacheKey};
use super::OptimisticCache;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::sync::watch;

const SNAPSHOT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CacheSnapshot {
    version: u32,
    saved_at: u64,
    entries: Vec<PersistedEntry>,
}

#[derive(Serialize, Deserialize)]
struct PersistedEntry {
    key: CacheKey,
    response_b64: String,
    rcode: u16,
    original_ttl: u32,
    inserted_at: u64,
    expires_at: u64,
    stale_until: u64,
    hit_count: u64,
    last_accessed: u64,
    route_tag: String,
    upstream: String,
    is_negative: bool,
    answer_summary: String,
}

pub fn save_snapshot(cache: &OptimisticCache, path: &Path) -> anyhow::Result<usize> {
    let now = unix_now_secs();
    let mut entries = Vec::new();
    for item in cache.entries.iter() {
        let e = item.value();
        if now >= e.stale_until {
            continue;
        }
        entries.push(PersistedEntry {
            key: item.key().clone(),
            response_b64: BASE64.encode(&e.response_wire),
            rcode: e.rcode,
            original_ttl: e.original_ttl,
            inserted_at: e.inserted_at,
            expires_at: e.expires_at,
            stale_until: e.stale_until,
            hit_count: e.hit_count,
            last_accessed: e.last_accessed,
            route_tag: e.route_tag.clone(),
            upstream: e.upstream.clone(),
            is_negative: e.is_negative,
            answer_summary: e.answer_summary.clone(),
        });
    }

    let count = entries.len();
    let snapshot = CacheSnapshot {
        version: SNAPSHOT_VERSION,
        saved_at: now,
        entries,
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = path.with_extension("json.tmp");
    let json = serde_json::to_vec(&snapshot)?;
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)?;

    Ok(count)
}

pub fn load_snapshot(cache: &OptimisticCache, path: &Path) -> anyhow::Result<(usize, usize)> {
    if !path.exists() {
        return Ok((0, 0));
    }
    let bytes = fs::read(path)?;
    let snapshot: CacheSnapshot = serde_json::from_slice(&bytes)?;
    if snapshot.version != SNAPSHOT_VERSION {
        tracing::warn!(
            "Ignoring cache snapshot {} with unsupported version {}",
            path.display(),
            snapshot.version
        );
        return Ok((0, 0));
    }

    let now = unix_now_secs();
    let mut fresh = 0usize;
    let mut stale = 0usize;

    for p in snapshot.entries {
        if now >= p.stale_until {
            continue;
        }
        let Ok(wire) = BASE64.decode(&p.response_b64) else {
            continue;
        };
        if now < p.expires_at {
            fresh += 1;
        } else {
            stale += 1;
        }
        cache.entries.insert(
            p.key,
            CacheEntry {
                response_wire: wire,
                rcode: p.rcode,
                original_ttl: p.original_ttl,
                inserted_at: p.inserted_at,
                expires_at: p.expires_at,
                stale_until: p.stale_until,
                hit_count: p.hit_count,
                last_accessed: p.last_accessed,
                route_tag: p.route_tag,
                upstream: p.upstream,
                is_negative: p.is_negative,
                answer_summary: p.answer_summary,
            },
        );
    }

    Ok((fresh, stale))
}

pub fn spawn_persist_loop(
    state: std::sync::Arc<crate::dns::handler::AppState>,
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let interval_secs = {
                let rt = state.runtime.load();
                rt.config.cache.persist_interval_secs
            };
            if interval_secs == 0 {
                // Check again later in case config reloads
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                    _ = shutdown.changed() => break,
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(interval_secs.max(10))) => {
                    let persist_path = state.runtime.load().config.cache.persist_file.clone();
                    if let Some(path) = persist_path {
                        let cache = state.cache.clone();
                        match tokio::task::spawn_blocking(move || save_snapshot(&cache, &path)).await {
                            Ok(Ok(n)) => tracing::debug!("Persisted {n} cache entries to disk"),
                            Ok(Err(e)) => tracing::warn!("Failed to persist cache snapshot: {e}"),
                            Err(e) => tracing::warn!("Cache persist task join error: {e}"),
                        }
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    });
}
