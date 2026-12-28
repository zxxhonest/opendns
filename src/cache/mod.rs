pub mod entry;
pub mod persist;
pub mod prefetch;

use crate::config::CacheConfig;
use dashmap::DashMap;
use entry::{unix_now_secs, CacheEntry, CacheEntryView, CacheKey, CacheState};
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::broadcast;

pub enum CacheLookup {
    Fresh {
        entry: CacheEntry,
        remaining_ttl: u32,
        should_prefetch: bool,
    },
    Stale {
        entry: CacheEntry,
        serve_ttl: u32,
    },
    Miss,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub total_entries: usize,
    pub fresh_entries: usize,
    pub stale_entries: usize,
    pub negative_entries: usize,
    pub in_flight_refreshes: usize,
    pub capacity: usize,
    pub usage_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheListResponse {
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub stats: CacheStats,
    pub items: Vec<CacheEntryView>,
}

pub enum SingleFlightRole {
    Leader(SingleFlightGuard),
    Follower(broadcast::Receiver<Result<Vec<u8>, String>>),
}

type FlightTx = Arc<broadcast::Sender<Result<Vec<u8>, String>>>;
type FlightMap = Arc<DashMap<CacheKey, FlightTx>>;

pub struct SingleFlightGuard {
    key: CacheKey,
    tx: FlightTx,
    map: FlightMap,
    completed: bool,
}

impl SingleFlightGuard {
    pub fn finish(mut self, result: Result<Vec<u8>, String>) {
        self.completed = true;
        self.map.remove(&self.key);
        let _ = self.tx.send(result);
    }
}

impl Drop for SingleFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.map.remove(&self.key);
            let _ = self.tx.send(Err("in-flight query cancelled".to_string()));
        }
    }
}

pub struct OptimisticCache {
    pub(crate) entries: DashMap<CacheKey, CacheEntry>,
    in_flight: FlightMap,
}

impl Default for OptimisticCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OptimisticCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            in_flight: Arc::new(DashMap::new()),
        }
    }

    pub fn acquire_flight(&self, key: &CacheKey) -> SingleFlightRole {
        if let Some(existing) = self.in_flight.get(key) {
            return SingleFlightRole::Follower(existing.value().subscribe());
        }
        let (tx, _rx) = broadcast::channel(8);
        let tx = Arc::new(tx);
        self.in_flight.insert(key.clone(), tx.clone());
        SingleFlightRole::Leader(SingleFlightGuard {
            key: key.clone(),
            tx,
            map: self.in_flight.clone(),
            completed: false,
        })
    }

    pub fn is_in_flight(&self, key: &CacheKey) -> bool {
        self.in_flight.contains_key(key)
    }

    pub fn lookup(
        &self,
        key: &CacheKey,
        expected_route_tag: &str,
        cfg: &CacheConfig,
    ) -> CacheLookup {
        let now = unix_now_secs();
        let mut remove_expired = false;

        let result = if let Some(mut entry) = self.entries.get_mut(key) {
            entry.last_accessed = now;

            // If routing group changed after config reload, serve stale if optimistic or miss
            if entry.route_tag != expected_route_tag {
                if cfg.optimistic_cache && now < entry.stale_until && (!entry.is_negative || cfg.serve_stale_negative) {
                    entry.hit_count += 1;
                    CacheLookup::Stale {
                        entry: entry.clone(),
                        serve_ttl: cfg.serve_stale_answer_ttl.max(1),
                    }
                } else {
                    remove_expired = true;
                    CacheLookup::Miss
                }
            } else if now < entry.expires_at {
                entry.hit_count += 1;
                let remaining = (entry.expires_at - now).max(1);
                let should_prefetch = is_prefetch_candidate(&entry, now, cfg);
                CacheLookup::Fresh {
                    entry: entry.clone(),
                    remaining_ttl: remaining.min(u32::MAX as u64) as u32,
                    should_prefetch,
                }
            } else if cfg.optimistic_cache
                && now < entry.stale_until
                && (!entry.is_negative || cfg.serve_stale_negative)
            {
                entry.hit_count += 1;
                CacheLookup::Stale {
                    entry: entry.clone(),
                    serve_ttl: cfg.serve_stale_answer_ttl.max(1),
                }
            } else {
                remove_expired = true;
                CacheLookup::Miss
            }
        } else {
            CacheLookup::Miss
        };

        if remove_expired {
            self.entries.remove(key);
        }

        result
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &self,
        key: CacheKey,
        response_wire: Vec<u8>,
        rcode: u16,
        raw_min_ttl: Option<u32>,
        is_negative: bool,
        answer_summary: String,
        route_tag: String,
        upstream: String,
        cfg: &CacheConfig,
    ) {
        let now = unix_now_secs();
        let effective_ttl = if is_negative {
            cfg.neg_ttl.max(5)
        } else {
            let base = raw_min_ttl.unwrap_or(cfg.min_cache_ttl);
            base.clamp(cfg.min_cache_ttl, cfg.max_cache_ttl)
        };

        let expires_at = now.saturating_add(effective_ttl as u64);
        let stale_window = if cfg.optimistic_cache && (!is_negative || cfg.serve_stale_negative) {
            cfg.serve_stale_ttl
        } else {
            0
        };
        let stale_until = expires_at.saturating_add(stale_window);

        // Preserve existing hit_count & last_accessed so hot domains stay hot across refreshes!
        let (prev_hits, prev_last_accessed) = self
            .entries
            .get(&key)
            .map(|e| (e.hit_count, e.last_accessed))
            .unwrap_or((1, now));

        self.entries.insert(
            key,
            CacheEntry {
                response_wire,
                rcode,
                original_ttl: effective_ttl,
                inserted_at: now,
                expires_at,
                stale_until,
                hit_count: prev_hits.max(1),
                last_accessed: prev_last_accessed.max(now),
                route_tag,
                upstream,
                is_negative,
                answer_summary,
            },
        );

        if self.entries.len() > cfg.cache_size && cfg.cache_size > 0 {
            self.evict_low_value(cfg.cache_size);
        }
    }

    /// Frequency-weighted eviction: removes expired entries first, then lowest hit_count / oldest last_accessed.
    fn evict_low_value(&self, capacity: usize) {
        let now = unix_now_secs();
        self.prune_expired_at(now);
        if self.entries.len() <= capacity {
            return;
        }
        let target_remove = (capacity / 20).max(1) + (self.entries.len().saturating_sub(capacity));
        let mut candidates: Vec<(CacheKey, u64, u64)> = self
            .entries
            .iter()
            .map(|item| (item.key().clone(), item.value().hit_count, item.value().last_accessed))
            .collect();
        candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
        for (key, _, _) in candidates.into_iter().take(target_remove) {
            self.entries.remove(&key);
        }
    }

    pub fn collect_prefetch_candidates(
        &self,
        now: u64,
        cfg: &CacheConfig,
        limit: usize,
    ) -> Vec<CacheKey> {
        let mut list: Vec<(CacheKey, u64)> = self
            .entries
            .iter()
            .filter(|item| is_prefetch_candidate(item.value(), now, cfg))
            .map(|item| (item.key().clone(), item.value().hit_count))
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.1));
        list.into_iter().take(limit).map(|(k, _)| k).collect()
    }

    pub fn stats(&self, capacity: usize) -> CacheStats {
        let now = unix_now_secs();
        let mut fresh_entries = 0usize;
        let mut stale_entries = 0usize;
        let mut negative_entries = 0usize;

        for item in self.entries.iter() {
            let e = item.value();
            if e.is_negative {
                negative_entries += 1;
            }
            match e.state_at(now) {
                CacheState::Fresh => fresh_entries += 1,
                CacheState::Stale => stale_entries += 1,
                CacheState::Expired => {}
            }
        }

        let total_entries = self.entries.len();
        let usage_percent = if capacity == 0 {
            0.0
        } else {
            ((total_entries as f64 / capacity as f64) * 100.0).min(100.0)
        };

        CacheStats {
            total_entries,
            fresh_entries,
            stale_entries,
            negative_entries,
            in_flight_refreshes: self.in_flight.len(),
            capacity,
            usage_percent,
        }
    }

    pub fn list_entries(
        &self,
        capacity: usize,
        search: Option<&str>,
        state_filter: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> CacheListResponse {
        let now = unix_now_secs();
        let search_norm = search.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let state_norm = state_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "all");

        let mut views: Vec<CacheEntryView> = self
            .entries
            .iter()
            .filter_map(|item| {
                let k = item.key();
                let e = item.value();
                let state = e.state_at(now);
                if let Some(ref s) = search_norm {
                    if !k.domain.contains(s) && !e.answer_summary.to_ascii_lowercase().contains(s) {
                        return None;
                    }
                }
                if let Some(ref sf) = state_norm {
                    let match_state = match sf.as_str() {
                        "fresh" => state == CacheState::Fresh,
                        "stale" => state == CacheState::Stale,
                        "negative" => e.is_negative,
                        _ => true,
                    };
                    if !match_state {
                        return None;
                    }
                }
                Some(CacheEntryView {
                    domain: k.domain.clone(),
                    qtype: k.qtype,
                    qtype_name: RecordType::from(k.qtype).to_string(),
                    qclass: k.qclass,
                    state,
                    rcode: e.rcode,
                    original_ttl: e.original_ttl,
                    remaining_ttl: e.remaining_ttl(now),
                    stale_remaining_secs: e.stale_remaining_secs(now),
                    hit_count: e.hit_count,
                    last_accessed: e.last_accessed,
                    inserted_at: e.inserted_at,
                    route_tag: e.route_tag.clone(),
                    upstream: e.upstream.clone(),
                    is_negative: e.is_negative,
                    answer_summary: e.answer_summary.clone(),
                })
            })
            .collect();

        views.sort_by(|a, b| b.hit_count.cmp(&a.hit_count).then_with(|| b.last_accessed.cmp(&a.last_accessed)));
        let total = views.len();
        let clamped_limit = limit.clamp(1, 500);
        let items = views.into_iter().skip(offset).take(clamped_limit).collect();

        CacheListResponse {
            total,
            offset,
            limit: clamped_limit,
            stats: self.stats(capacity),
            items,
        }
    }

    pub fn evict(&self, key: &CacheKey) -> bool {
        self.entries.remove(key).is_some()
    }

    pub fn flush(&self) -> usize {
        let len = self.entries.len();
        self.entries.clear();
        len
    }

    pub fn prune_expired(&self) -> usize {
        self.prune_expired_at(unix_now_secs())
    }

    fn prune_expired_at(&self, now: u64) -> usize {
        let to_remove: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|item| now >= item.value().stale_until)
            .map(|item| item.key().clone())
            .collect();
        let removed = to_remove.len();
        for key in to_remove {
            self.entries.remove(&key);
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Test helper to force an entry's expiration timestamp into the past while keeping stale window valid.
    pub fn force_stale_for_test(&self, key: &CacheKey) {
        let now = unix_now_secs();
        if let Some(mut e) = self.entries.get_mut(key) {
            e.expires_at = now.saturating_sub(1);
            if e.stale_until <= now {
                e.stale_until = now.saturating_add(3600);
            }
        }
    }

    /// Test helper to force an entry into the prefetch window.
    pub fn force_near_expiry_for_test(&self, key: &CacheKey, remaining_secs: u64, hits: u64) {
        let now = unix_now_secs();
        if let Some(mut e) = self.entries.get_mut(key) {
            e.expires_at = now.saturating_add(remaining_secs);
            e.hit_count = hits;
            e.last_accessed = now;
        }
    }
}

fn is_prefetch_candidate(entry: &CacheEntry, now: u64, cfg: &CacheConfig) -> bool {
    if !cfg.prefetch || entry.is_negative {
        return false;
    }
    if entry.hit_count < cfg.prefetch_min_hits {
        return false;
    }
    if now.saturating_sub(entry.last_accessed) > cfg.prefetch_active_window {
        return false;
    }
    if now >= entry.expires_at {
        return false;
    }
    let remaining = entry.expires_at - now;
    let threshold_secs =
        ((entry.original_ttl as u64) * (cfg.prefetch_threshold_percent as u64)) / 100;
    remaining <= cfg.prefetch_min_ttl || remaining <= threshold_secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_fresh_stale_miss_and_hit_count_preservation() {
        let cache = OptimisticCache::new();
        let cfg = CacheConfig::default();
        let key = CacheKey::new("Example.COM.", 1, 1);

        cache.insert(
            key.clone(),
            vec![1, 2, 3],
            0,
            Some(60),
            false,
            "93.184.216.34".into(),
            "group:default".into(),
            "223.5.5.5".into(),
            &cfg,
        );

        match cache.lookup(&key, "group:default", &cfg) {
            CacheLookup::Fresh { entry, .. } => assert_eq!(entry.hit_count, 2),
            _ => panic!("expected Fresh hit"),
        }

        // Force entry into stale window
        cache.force_stale_for_test(&key);
        match cache.lookup(&key, "group:default", &cfg) {
            CacheLookup::Stale { entry, serve_ttl } => {
                assert_eq!(entry.hit_count, 3);
                assert_eq!(serve_ttl, cfg.serve_stale_answer_ttl);
            }
            _ => panic!("expected Stale hit"),
        }

        // Re-inserting updated record preserves hit_count
        cache.insert(
            key.clone(),
            vec![4, 5, 6],
            0,
            Some(120),
            false,
            "1.2.3.4".into(),
            "group:default".into(),
            "223.5.5.5".into(),
            &cfg,
        );
        match cache.lookup(&key, "group:default", &cfg) {
            CacheLookup::Fresh { entry, .. } => {
                assert_eq!(entry.response_wire, vec![4, 5, 6]);
                assert!(entry.hit_count >= 4);
            }
            _ => panic!("expected Fresh hit after refresh"),
        }
    }

    #[test]
    fn test_prefetch_candidate_detection() {
        let cache = OptimisticCache::new();
        let cfg = CacheConfig {
            prefetch: true,
            prefetch_min_hits: 2,
            prefetch_min_ttl: 15,
            prefetch_threshold_percent: 20,
            ..Default::default()
        };
        let key = CacheKey::new("hot.example.com", 1, 1);
        cache.insert(
            key.clone(),
            vec![1],
            0,
            Some(300),
            false,
            "1.1.1.1".into(),
            "group:default".into(),
            "223.5.5.5".into(),
            &cfg,
        );
        cache.force_near_expiry_for_test(&key, 10, 5);
        let cands = cache.collect_prefetch_candidates(unix_now_secs(), &cfg, 10);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0], key);
    }

    #[test]
    fn test_snapshot_persistence_roundtrip() {
        let dir = TempDir::new().unwrap();
        let snap_path = dir.path().join("cache.json");
        let cfg = CacheConfig::default();

        let cache1 = OptimisticCache::new();
        let key = CacheKey::new("persist.example.com", 1, 1);
        cache1.insert(
            key.clone(),
            vec![0xaa, 0xbb, 0xcc],
            0,
            Some(300),
            false,
            "10.20.30.40".into(),
            "group:cn".into(),
            "223.5.5.5".into(),
            &cfg,
        );
        let saved = persist::save_snapshot(&cache1, &snap_path).unwrap();
        assert_eq!(saved, 1);

        let cache2 = OptimisticCache::new();
        let (fresh, stale) = persist::load_snapshot(&cache2, &snap_path).unwrap();
        assert_eq!(fresh, 1);
        assert_eq!(stale, 0);

        match cache2.lookup(&key, "group:cn", &cfg) {
            CacheLookup::Fresh { entry, .. } => assert_eq!(entry.response_wire, vec![0xaa, 0xbb, 0xcc]),
            _ => panic!("expected warm cache hit after reload"),
        }
    }

    #[tokio::test]
    async fn test_single_flight_dedup() {
        let cache = Arc::new(OptimisticCache::new());
        let key = CacheKey::new("flight.example.com", 1, 1);

        let role1 = cache.acquire_flight(&key);
        let role2 = cache.acquire_flight(&key);

        let guard = match role1 {
            SingleFlightRole::Leader(g) => g,
            _ => panic!("first caller must be leader"),
        };
        let mut rx = match role2 {
            SingleFlightRole::Follower(r) => r,
            _ => panic!("second caller must be follower"),
        };

        let task = tokio::spawn(async move { rx.recv().await.unwrap() });
        guard.finish(Ok(vec![7, 8, 9]));
        assert_eq!(task.await.unwrap().unwrap(), vec![7, 8, 9]);
    }
}
