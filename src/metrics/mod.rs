use crate::cache::entry::unix_now_secs;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

const MAX_TRACKED_TOP_ITEMS: usize = 2000;
const TIMESERIES_BUCKETS: usize = 1440; // 24 hours at 1-minute resolution

/// Upper bounds in microseconds for logarithmic latency histogram (43 bounds -> 44 bins).
const LATENCY_BIN_BOUNDS_US: [u64; 43] = [
    50, 100, 200, 300, 500, 750, 1_000, 1_500, 2_000, 3_000, 4_000, 5_000, 7_000, 10_000, 12_000,
    15_000, 20_000, 25_000, 30_000, 40_000, 50_000, 60_000, 75_000, 90_000, 110_000, 130_000,
    160_000, 200_000, 250_000, 300_000, 400_000, 500_000, 650_000, 800_000, 1_000_000, 1_250_000,
    1_500_000, 2_000_000, 2_500_000, 3_000_000, 4_000_000, 5_000_000, 10_000_000,
];
const LATENCY_BIN_COUNT: usize = LATENCY_BIN_BOUNDS_US.len() + 1;

#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    bins: [u64; LATENCY_BIN_COUNT],
    total: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            bins: [0u64; LATENCY_BIN_COUNT],
            total: 0,
        }
    }
}

impl LatencyHistogram {
    pub fn record(&mut self, latency_us: u64) {
        let idx = LATENCY_BIN_BOUNDS_US.partition_point(|&b| latency_us > b);
        self.bins[idx] += 1;
        self.total += 1;
    }

    pub fn merge_from(&mut self, other: &Self) {
        for i in 0..LATENCY_BIN_COUNT {
            self.bins[i] += other.bins[i];
        }
        self.total += other.total;
    }

    pub fn percentile_ms(&self, p: f64) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let target = (self.total as f64 * p.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut cum = 0u64;
        for (idx, &count) in self.bins.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let prev_cum = cum;
            cum += count;
            if cum >= target {
                if idx >= LATENCY_BIN_BOUNDS_US.len() {
                    return 10_000.0;
                }
                let lower = if idx == 0 {
                    0.0
                } else {
                    LATENCY_BIN_BOUNDS_US[idx - 1] as f64
                };
                let upper = LATENCY_BIN_BOUNDS_US[idx] as f64;
                let frac = (target - prev_cum) as f64 / count as f64;
                let us = lower + (upper - lower) * frac;
                return us / 1000.0;
            }
        }
        10_000.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    FreshHit,
    StaleHit,
    Local,
    Blocked,
    Upstream,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogEntry {
    pub id: u64,
    pub timestamp: u64,
    pub client_ip: String,
    pub domain: String,
    pub qtype: String,
    pub status: QueryStatus,
    pub rule: String,
    pub upstream: Option<String>,
    pub answers: String,
    pub latency_ms: f64,
    pub ttl: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimeSeriesBucket {
    pub minute_ts: u64,
    pub bucket_secs: u64,
    pub total: u64,
    pub fresh_hits: u64,
    pub stale_hits: u64,
    pub local_hits: u64,
    pub blocked: u64,
    pub misses: u64,
    pub timeouts: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Default)]
struct MinuteRecord {
    bucket: TimeSeriesBucket,
    prefetch_refreshes: u64,
    total_latency_us: u64,
    cache_latency_us: u64,
    cache_latency_count: u64,
    upstream_latency_us: u64,
    upstream_latency_count: u64,
    latency_hist: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowedSummary {
    pub range: String,
    pub range_secs: u64,
    pub bucket_secs: u64,
    pub total: u64,
    pub cache_hits: u64,
    pub fresh_hits: u64,
    pub stale_hits: u64,
    pub local_hits: u64,
    pub blocked: u64,
    pub upstream: u64,
    pub timeouts: u64,
    pub errors: u64,
    pub cache_hit_rate: f64,
    pub overall_fast_rate: f64,
    pub prefetch_refreshes: u64,
    pub avg_latency_ms: f64,
    pub p50_latency_ms: f64,
    pub p90_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub avg_cache_latency_ms: f64,
    pub avg_upstream_latency_ms: f64,
    pub avg_qps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesResponse {
    pub range: String,
    pub summary: WindowedSummary,
    pub buckets: Vec<TimeSeriesBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewMetrics {
    pub uptime_secs: u64,
    pub qps: f64,
    pub total_queries: u64,
    pub fresh_hits: u64,
    pub stale_hits: u64,
    pub local_hits: u64,
    pub blocked_queries: u64,
    pub misses: u64,
    pub timeouts: u64,
    pub errors: u64,
    pub prefetch_refreshes: u64,
    /// `(fresh_hits + stale_hits) / (fresh_hits + stale_hits + misses) * 100`
    pub cache_hit_rate: f64,
    /// `(fresh_hits + stale_hits + local_hits + blocked_queries) / total_queries * 100`
    pub overall_fast_rate: f64,
    pub avg_latency_ms: f64,
    pub p50_latency_ms: f64,
    pub p90_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub avg_cache_latency_ms: f64,
    pub avg_upstream_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopItem {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopStats {
    pub domains: Vec<TopItem>,
    pub blocked_domains: Vec<TopItem>,
    pub clients: Vec<TopItem>,
}

pub struct Metrics {
    started_at: u64,
    next_log_id: AtomicU64,
    total_queries: AtomicU64,
    fresh_hits: AtomicU64,
    stale_hits: AtomicU64,
    local_hits: AtomicU64,
    blocked_queries: AtomicU64,
    misses: AtomicU64,
    timeouts: AtomicU64,
    errors: AtomicU64,
    prefetch_refreshes: AtomicU64,
    total_latency_us: AtomicU64,
    cache_latency_us: AtomicU64,
    cache_latency_count: AtomicU64,
    upstream_latency_us: AtomicU64,
    upstream_latency_count: AtomicU64,

    all_time_latency_hist: RwLock<LatencyHistogram>,
    timeseries: RwLock<VecDeque<MinuteRecord>>,
    recent_timestamps: RwLock<VecDeque<u64>>,
    logs: RwLock<VecDeque<QueryLogEntry>>,
    max_logs: AtomicU64,

    top_domains: DashMap<String, u64>,
    top_blocked: DashMap<String, u64>,
    top_clients: DashMap<String, u64>,
}

impl Metrics {
    pub fn new(max_logs: usize) -> Self {
        Self {
            started_at: unix_now_secs(),
            next_log_id: AtomicU64::new(1),
            total_queries: AtomicU64::new(0),
            fresh_hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            local_hits: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            prefetch_refreshes: AtomicU64::new(0),
            total_latency_us: AtomicU64::new(0),
            cache_latency_us: AtomicU64::new(0),
            cache_latency_count: AtomicU64::new(0),
            upstream_latency_us: AtomicU64::new(0),
            upstream_latency_count: AtomicU64::new(0),
            all_time_latency_hist: RwLock::new(LatencyHistogram::default()),
            timeseries: RwLock::new(VecDeque::with_capacity(TIMESERIES_BUCKETS)),
            recent_timestamps: RwLock::new(VecDeque::with_capacity(1024)),
            logs: RwLock::new(VecDeque::with_capacity(max_logs.min(10000))),
            max_logs: AtomicU64::new(max_logs.max(100) as u64),
            top_domains: DashMap::new(),
            top_blocked: DashMap::new(),
            top_clients: DashMap::new(),
        }
    }

    pub fn set_max_logs(&self, max_logs: usize) {
        self.max_logs.store(max_logs.max(100) as u64, Ordering::Relaxed);
    }

    pub fn record_prefetch_refresh(&self) {
        let now = unix_now_secs();
        self.prefetch_refreshes.fetch_add(1, Ordering::Relaxed);
        let minute_ts = (now / 60) * 60;
        if let Ok(mut ts) = self.timeseries.write() {
            let rec = ensure_minute_record(&mut ts, minute_ts);
            rec.prefetch_refreshes += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_query(
        &self,
        client_ip: String,
        domain: String,
        qtype: String,
        status: QueryStatus,
        rule: String,
        upstream: Option<String>,
        answers: String,
        latency_us: u64,
        ttl: u32,
    ) {
        let now = unix_now_secs();
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        self.total_latency_us.fetch_add(latency_us, Ordering::Relaxed);

        let is_cache_lat = matches!(
            status,
            QueryStatus::FreshHit | QueryStatus::StaleHit | QueryStatus::Local
        );
        let is_upstream_lat = status == QueryStatus::Upstream;

        match status {
            QueryStatus::FreshHit => {
                self.fresh_hits.fetch_add(1, Ordering::Relaxed);
                self.cache_latency_us.fetch_add(latency_us, Ordering::Relaxed);
                self.cache_latency_count.fetch_add(1, Ordering::Relaxed);
            }
            QueryStatus::StaleHit => {
                self.stale_hits.fetch_add(1, Ordering::Relaxed);
                self.cache_latency_us.fetch_add(latency_us, Ordering::Relaxed);
                self.cache_latency_count.fetch_add(1, Ordering::Relaxed);
            }
            QueryStatus::Local => {
                self.local_hits.fetch_add(1, Ordering::Relaxed);
                self.cache_latency_us.fetch_add(latency_us, Ordering::Relaxed);
                self.cache_latency_count.fetch_add(1, Ordering::Relaxed);
            }
            QueryStatus::Blocked => {
                self.blocked_queries.fetch_add(1, Ordering::Relaxed);
                increment_bounded(&self.top_blocked, &domain);
            }
            QueryStatus::Upstream => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                self.upstream_latency_us.fetch_add(latency_us, Ordering::Relaxed);
                self.upstream_latency_count.fetch_add(1, Ordering::Relaxed);
            }
            QueryStatus::Timeout => {
                self.timeouts.fetch_add(1, Ordering::Relaxed);
            }
            QueryStatus::Error => {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        if let Ok(mut hist) = self.all_time_latency_hist.write() {
            hist.record(latency_us);
        }

        increment_bounded(&self.top_domains, &domain);
        increment_bounded(&self.top_clients, &client_ip);

        // Update 10-second QPS window
        if let Ok(mut win) = self.recent_timestamps.write() {
            win.push_back(now);
            let cutoff = now.saturating_sub(10);
            while let Some(&front) = win.front() {
                if front < cutoff {
                    win.pop_front();
                } else {
                    break;
                }
            }
        }

        // Update 1-minute ring buffer (retains 24 hours)
        let minute_ts = (now / 60) * 60;
        if let Ok(mut ts) = self.timeseries.write() {
            let rec = ensure_minute_record(&mut ts, minute_ts);
            rec.bucket.total += 1;
            rec.total_latency_us += latency_us;
            rec.latency_hist.record(latency_us);
            if is_cache_lat {
                rec.cache_latency_us += latency_us;
                rec.cache_latency_count += 1;
            }
            if is_upstream_lat {
                rec.upstream_latency_us += latency_us;
                rec.upstream_latency_count += 1;
            }
            match status {
                QueryStatus::FreshHit => rec.bucket.fresh_hits += 1,
                QueryStatus::StaleHit => rec.bucket.stale_hits += 1,
                QueryStatus::Local => rec.bucket.local_hits += 1,
                QueryStatus::Blocked => rec.bucket.blocked += 1,
                QueryStatus::Upstream => rec.bucket.misses += 1,
                QueryStatus::Timeout => rec.bucket.timeouts += 1,
                QueryStatus::Error => rec.bucket.errors += 1,
            }
        }

        // Append query log
        let id = self.next_log_id.fetch_add(1, Ordering::Relaxed);
        let max_len = self.max_logs.load(Ordering::Relaxed) as usize;
        if let Ok(mut logs) = self.logs.write() {
            logs.push_front(QueryLogEntry {
                id,
                timestamp: now,
                client_ip,
                domain,
                qtype,
                status,
                rule,
                upstream,
                answers,
                latency_ms: (latency_us as f64) / 1000.0,
                ttl,
            });
            while logs.len() > max_len {
                logs.pop_back();
            }
        }
    }

    pub fn overview(&self) -> OverviewMetrics {
        let now = unix_now_secs();
        let total = self.total_queries.load(Ordering::Relaxed);
        let fresh = self.fresh_hits.load(Ordering::Relaxed);
        let stale = self.stale_hits.load(Ordering::Relaxed);
        let local = self.local_hits.load(Ordering::Relaxed);
        let blocked = self.blocked_queries.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let timeouts = self.timeouts.load(Ordering::Relaxed);
        let errors = self.errors.load(Ordering::Relaxed);
        let prefetch_refreshes = self.prefetch_refreshes.load(Ordering::Relaxed);

        let cache_hit_rate = if total == 0 {
            0.0
        } else {
            ((fresh + stale + local) as f64 / total as f64) * 100.0
        };
        let overall_fast_rate = if total == 0 {
            0.0
        } else {
            ((fresh + stale + local + blocked) as f64 / total as f64) * 100.0
        };

        let total_lat_us = self.total_latency_us.load(Ordering::Relaxed);
        let cache_lat_us = self.cache_latency_us.load(Ordering::Relaxed);
        let cache_lat_cnt = self.cache_latency_count.load(Ordering::Relaxed);
        let up_lat_us = self.upstream_latency_us.load(Ordering::Relaxed);
        let up_lat_cnt = self.upstream_latency_count.load(Ordering::Relaxed);

        let (p50_latency_ms, p90_latency_ms, p99_latency_ms) = self
            .all_time_latency_hist
            .read()
            .map(|h| (h.percentile_ms(0.50), h.percentile_ms(0.90), h.percentile_ms(0.99)))
            .unwrap_or((0.0, 0.0, 0.0));

        let qps = if let Ok(win) = self.recent_timestamps.read() {
            let cutoff = now.saturating_sub(10);
            let count = win.iter().rev().take_while(|&&t| t >= cutoff).count();
            count as f64 / 10.0
        } else {
            0.0
        };

        OverviewMetrics {
            uptime_secs: now.saturating_sub(self.started_at),
            qps,
            total_queries: total,
            fresh_hits: fresh,
            stale_hits: stale,
            local_hits: local,
            blocked_queries: blocked,
            misses,
            timeouts,
            errors,
            prefetch_refreshes,
            cache_hit_rate,
            overall_fast_rate,
            avg_latency_ms: if total == 0 {
                0.0
            } else {
                (total_lat_us as f64 / total as f64) / 1000.0
            },
            p50_latency_ms,
            p90_latency_ms,
            p99_latency_ms,
            avg_cache_latency_ms: if cache_lat_cnt == 0 {
                0.0
            } else {
                (cache_lat_us as f64 / cache_lat_cnt as f64) / 1000.0
            },
            avg_upstream_latency_ms: if up_lat_cnt == 0 {
                0.0
            } else {
                (up_lat_us as f64 / up_lat_cnt as f64) / 1000.0
            },
        }
    }

    pub fn timeseries_range(&self, range: &str) -> TimeSeriesResponse {
        let now = unix_now_secs();
        self.timeseries_range_at(range, now)
    }

    fn timeseries_range_at(&self, range: &str, now: u64) -> TimeSeriesResponse {
        let is_all = matches!(
            range.trim().to_ascii_lowercase().as_str(),
            "all" | "total" | "uptime"
        );
        if is_all {
            let chart = self.timeseries_window_at("24h", 86400, 1800, now);
            let ov = self.overview();
            let cache_hits = ov.fresh_hits + ov.stale_hits;
            return TimeSeriesResponse {
                range: "all".to_string(),
                summary: WindowedSummary {
                    range: "all".to_string(),
                    range_secs: ov.uptime_secs.max(1),
                    bucket_secs: 1800,
                    total: ov.total_queries,
                    cache_hits,
                    fresh_hits: ov.fresh_hits,
                    stale_hits: ov.stale_hits,
                    local_hits: ov.local_hits,
                    blocked: ov.blocked_queries,
                    upstream: ov.misses,
                    timeouts: ov.timeouts,
                    errors: ov.errors,
                    cache_hit_rate: ov.cache_hit_rate,
                    overall_fast_rate: ov.overall_fast_rate,
                    prefetch_refreshes: ov.prefetch_refreshes,
                    avg_latency_ms: ov.avg_latency_ms,
                    p50_latency_ms: ov.p50_latency_ms,
                    p90_latency_ms: ov.p90_latency_ms,
                    p99_latency_ms: ov.p99_latency_ms,
                    avg_cache_latency_ms: ov.avg_cache_latency_ms,
                    avg_upstream_latency_ms: ov.avg_upstream_latency_ms,
                    avg_qps: ov.qps,
                },
                buckets: chart.buckets,
            };
        }

        let (canonical, range_secs, bucket_secs) = parse_time_range(range);
        self.timeseries_window_at(canonical, range_secs, bucket_secs, now)
    }

    fn timeseries_window_at(
        &self,
        canonical: &str,
        range_secs: u64,
        bucket_secs: u64,
        now: u64,
    ) -> TimeSeriesResponse {
        let num_buckets = (range_secs / bucket_secs) as usize;
        let end_bucket_ts = (now / bucket_secs) * bucket_secs;
        let start_ts = end_bucket_ts.saturating_sub((num_buckets as u64 - 1) * bucket_secs);
        let end_exclusive = end_bucket_ts.saturating_add(bucket_secs);

        let mut buckets: Vec<TimeSeriesBucket> = (0..num_buckets)
            .map(|i| TimeSeriesBucket {
                minute_ts: start_ts + (i as u64) * bucket_secs,
                bucket_secs,
                ..Default::default()
            })
            .collect();

        let mut total_latency_us = 0u64;
        let mut cache_latency_us = 0u64;
        let mut cache_latency_count = 0u64;
        let mut upstream_latency_us = 0u64;
        let mut upstream_latency_count = 0u64;
        let mut prefetch_refreshes = 0u64;
        let mut merged_hist = LatencyHistogram::default();

        if let Ok(ts) = self.timeseries.read() {
            for rec in ts.iter() {
                let b = &rec.bucket;
                if b.minute_ts >= start_ts && b.minute_ts < end_exclusive {
                    let idx = ((b.minute_ts - start_ts) / bucket_secs) as usize;
                    if let Some(dst) = buckets.get_mut(idx) {
                        dst.total += b.total;
                        dst.fresh_hits += b.fresh_hits;
                        dst.stale_hits += b.stale_hits;
                        dst.local_hits += b.local_hits;
                        dst.blocked += b.blocked;
                        dst.misses += b.misses;
                        dst.timeouts += b.timeouts;
                        dst.errors += b.errors;
                    }
                    prefetch_refreshes += rec.prefetch_refreshes;
                    total_latency_us += rec.total_latency_us;
                    cache_latency_us += rec.cache_latency_us;
                    cache_latency_count += rec.cache_latency_count;
                    upstream_latency_us += rec.upstream_latency_us;
                    upstream_latency_count += rec.upstream_latency_count;
                    merged_hist.merge_from(&rec.latency_hist);
                }
            }
        }

        let mut total = 0u64;
        let mut fresh_hits = 0u64;
        let mut stale_hits = 0u64;
        let mut local_hits = 0u64;
        let mut blocked = 0u64;
        let mut upstream = 0u64;
        let mut timeouts = 0u64;
        let mut errors = 0u64;

        for b in &buckets {
            total += b.total;
            fresh_hits += b.fresh_hits;
            stale_hits += b.stale_hits;
            local_hits += b.local_hits;
            blocked += b.blocked;
            upstream += b.misses;
            timeouts += b.timeouts;
            errors += b.errors;
        }

        let cache_hits = fresh_hits + stale_hits;
        let cache_hit_rate = if total == 0 {
            0.0
        } else {
            ((cache_hits + local_hits) as f64 / total as f64) * 100.0
        };
        let overall_fast_rate = if total == 0 {
            0.0
        } else {
            ((cache_hits + local_hits + blocked) as f64 / total as f64) * 100.0
        };
        let avg_latency_ms = if total == 0 {
            0.0
        } else {
            (total_latency_us as f64 / total as f64) / 1000.0
        };
        let avg_cache_latency_ms = if cache_latency_count == 0 {
            0.0
        } else {
            (cache_latency_us as f64 / cache_latency_count as f64) / 1000.0
        };
        let avg_upstream_latency_ms = if upstream_latency_count == 0 {
            0.0
        } else {
            (upstream_latency_us as f64 / upstream_latency_count as f64) / 1000.0
        };
        let p50_latency_ms = merged_hist.percentile_ms(0.50);
        let p90_latency_ms = merged_hist.percentile_ms(0.90);
        let p99_latency_ms = merged_hist.percentile_ms(0.99);
        let avg_qps = total as f64 / range_secs as f64;

        TimeSeriesResponse {
            range: canonical.to_string(),
            summary: WindowedSummary {
                range: canonical.to_string(),
                range_secs,
                bucket_secs,
                total,
                cache_hits,
                fresh_hits,
                stale_hits,
                local_hits,
                blocked,
                upstream,
                timeouts,
                errors,
                cache_hit_rate,
                overall_fast_rate,
                prefetch_refreshes,
                avg_latency_ms,
                p50_latency_ms,
                p90_latency_ms,
                p99_latency_ms,
                avg_cache_latency_ms,
                avg_upstream_latency_ms,
                avg_qps,
            },
            buckets,
        }
    }

    pub fn top(&self, limit: usize) -> TopStats {
        let n = limit.clamp(1, 50);
        TopStats {
            domains: top_n(&self.top_domains, n),
            blocked_domains: top_n(&self.top_blocked, n),
            clients: top_n(&self.top_clients, n),
        }
    }

    pub fn query_logs(
        &self,
        search: Option<&str>,
        status: Option<&str>,
        qtype: Option<&str>,
        limit: usize,
    ) -> Vec<QueryLogEntry> {
        let search_norm = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let status_norm = status
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let qtype_norm = qtype
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty() && s != "ALL");

        let Ok(logs) = self.logs.read() else {
            return Vec::new();
        };

        logs.iter()
            .filter(|entry| {
                if let Some(ref s) = search_norm {
                    if !entry.domain.contains(s)
                        && !entry.client_ip.to_ascii_lowercase().contains(s)
                        && !entry.answers.to_ascii_lowercase().contains(s)
                    {
                        return false;
                    }
                }
                if let Some(ref st) = status_norm {
                    let ok = match st.as_str() {
                        "cache" => {
                            matches!(entry.status, QueryStatus::FreshHit | QueryStatus::StaleHit)
                        }
                        "fresh_hit" | "fresh" => entry.status == QueryStatus::FreshHit,
                        "stale_hit" | "stale" => entry.status == QueryStatus::StaleHit,
                        "local" => entry.status == QueryStatus::Local,
                        "blocked" => entry.status == QueryStatus::Blocked,
                        "local_or_blocked" => {
                            matches!(entry.status, QueryStatus::Local | QueryStatus::Blocked)
                        }
                        "upstream" | "miss" => entry.status == QueryStatus::Upstream,
                        "timeout" => entry.status == QueryStatus::Timeout,
                        "error" => entry.status == QueryStatus::Error,
                        _ => true,
                    };
                    if !ok {
                        return false;
                    }
                }
                if let Some(ref qt) = qtype_norm {
                    if &entry.qtype != qt {
                        return false;
                    }
                }
                true
            })
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }
}

fn ensure_minute_record(ts: &mut VecDeque<MinuteRecord>, minute_ts: u64) -> &mut MinuteRecord {
    let need_new = ts.back().is_none_or(|r| r.bucket.minute_ts != minute_ts);
    if need_new {
        ts.push_back(MinuteRecord {
            bucket: TimeSeriesBucket {
                minute_ts,
                bucket_secs: 60,
                ..Default::default()
            },
            ..Default::default()
        });
        while ts.len() > TIMESERIES_BUCKETS {
            ts.pop_front();
        }
    }
    ts.back_mut().unwrap()
}

fn parse_time_range(raw: &str) -> (&'static str, u64, u64) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "15m" | "15min" => ("15m", 900, 60),
        "30m" | "30min" => ("30m", 1800, 60),
        "1h" | "60m" | "60min" => ("1h", 3600, 120),
        "6h" => ("6h", 21600, 600),
        "24h" | "1d" => ("24h", 86400, 1800),
        _ => ("30m", 1800, 60),
    }
}

fn increment_bounded(map: &DashMap<String, u64>, key: &str) {
    if key.is_empty() {
        return;
    }
    if map.contains_key(key) {
        if let Some(mut v) = map.get_mut(key) {
            *v += 1;
        }
        return;
    }
    if map.len() >= MAX_TRACKED_TOP_ITEMS {
        if let Some(victim) = map
            .iter()
            .find(|item| *item.value() <= 1)
            .map(|item| item.key().clone())
        {
            map.remove(&victim);
        } else {
            return;
        }
    }
    map.insert(key.to_string(), 1);
}

fn top_n(map: &DashMap<String, u64>, limit: usize) -> Vec<TopItem> {
    let mut items: Vec<TopItem> = map
        .iter()
        .map(|item| TopItem {
            name: item.key().clone(),
            count: *item.value(),
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(limit);
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_record(metrics: &Metrics, rec: MinuteRecord) {
        let mut ts = metrics.timeseries.write().unwrap();
        ts.push_back(rec);
    }

    #[test]
    fn test_latency_histogram_percentiles_and_merge() {
        let mut empty = LatencyHistogram::default();
        assert_eq!(empty.percentile_ms(0.50), 0.0);
        assert_eq!(empty.percentile_ms(0.99), 0.0);

        let mut h1 = LatencyHistogram::default();
        // 80 fast cache queries at ~150 us
        for _ in 0..80 {
            h1.record(150);
        }
        let mut h2 = LatencyHistogram::default();
        // 15 medium queries at ~20 ms, 5 slow tail queries at ~250 ms
        for _ in 0..15 {
            h2.record(20_000);
        }
        for _ in 0..5 {
            h2.record(250_000);
        }
        h1.merge_from(&h2);

        let p50 = h1.percentile_ms(0.50);
        let p90 = h1.percentile_ms(0.90);
        let p99 = h1.percentile_ms(0.99);
        assert!(p50 <= 0.25, "expected fast p50, got {p50}");
        assert!((15.0..=25.0).contains(&p90), "expected ~20ms p90, got {p90}");
        assert!((200.0..=260.0).contains(&p99), "expected ~250ms p99, got {p99}");
        assert!(p50 <= p90 && p90 <= p99);

        // Record overflow bin (> 10s)
        empty.record(15_000_000);
        assert_eq!(empty.percentile_ms(0.99), 10_000.0);
    }

    #[test]
    fn test_overview_counts_all_statuses_including_timeout() {
        let m = Metrics::new(200);
        let statuses = [
            QueryStatus::FreshHit,
            QueryStatus::StaleHit,
            QueryStatus::Local,
            QueryStatus::Blocked,
            QueryStatus::Upstream,
            QueryStatus::Timeout,
            QueryStatus::Error,
        ];
        for (i, status) in statuses.into_iter().enumerate() {
            m.record_query(
                "127.0.0.1".into(),
                format!("d{i}.example.com"),
                "A".into(),
                status,
                "test".into(),
                None,
                "ans".into(),
                (i as u64 + 1) * 1000,
                60,
            );
        }
        m.record_prefetch_refresh();

        let ov = m.overview();
        assert_eq!(ov.total_queries, 7);
        assert_eq!(ov.fresh_hits, 1);
        assert_eq!(ov.stale_hits, 1);
        assert_eq!(ov.local_hits, 1);
        assert_eq!(ov.blocked_queries, 1);
        assert_eq!(ov.misses, 1);
        assert_eq!(ov.timeouts, 1);
        assert_eq!(ov.errors, 1);
        assert_eq!(ov.prefetch_refreshes, 1);
        assert!((ov.cache_hit_rate - (3.0 / 7.0 * 100.0)).abs() < 0.01);
        assert!(ov.p50_latency_ms <= ov.p90_latency_ms && ov.p90_latency_ms <= ov.p99_latency_ms);
        assert!(ov.p99_latency_ms >= 5.0);

        let all = m.timeseries_range("all");
        assert_eq!(all.range, "all");
        assert_eq!(all.summary.total, 7);
        assert_eq!(all.summary.prefetch_refreshes, 1);
        assert_eq!(all.buckets.len(), 48);

        assert_eq!(m.query_logs(None, Some("timeout"), None, 50).len(), 1);
        assert_eq!(m.query_logs(None, Some("cache"), None, 50).len(), 2);
    }

    #[test]
    fn test_timeseries_ranges_and_window_aggregation() {
        let m = Metrics::new(200);
        // Align `now` cleanly to a 30-minute boundary + 5 minutes so window offsets are exact
        let now = 1_700_002_800 + 300;
        let current_min = (now / 60) * 60;

        let mut h_recent = LatencyHistogram::default();
        for _ in 0..9 {
            h_recent.record(500);
        }
        h_recent.record(200_000);

        // 5 minutes ago: inside 15m, 30m, 1h, 6h, 24h
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 5 * 60,
                    bucket_secs: 60,
                    total: 10,
                    fresh_hits: 6,
                    stale_hits: 2,
                    misses: 1,
                    timeouts: 1,
                    ..Default::default()
                },
                prefetch_refreshes: 3,
                total_latency_us: 204_500,
                cache_latency_us: 4_000,
                cache_latency_count: 8,
                upstream_latency_us: 500,
                upstream_latency_count: 1,
                latency_hist: h_recent,
            },
        );
        // 20 minutes ago: outside 15m, inside 30m, 1h, 6h, 24h
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 20 * 60,
                    bucket_secs: 60,
                    total: 4,
                    fresh_hits: 1,
                    local_hits: 2,
                    errors: 1,
                    ..Default::default()
                },
                prefetch_refreshes: 1,
                ..Default::default()
            },
        );
        // 45 minutes ago: outside 30m, inside 1h, 6h, 24h
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 45 * 60,
                    bucket_secs: 60,
                    total: 3,
                    blocked: 2,
                    misses: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        // 3 hours ago: outside 1h, inside 6h, 24h
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 180 * 60,
                    bucket_secs: 60,
                    total: 5,
                    stale_hits: 5,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        // 12 hours ago: outside 6h, inside 24h
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 720 * 60,
                    bucket_secs: 60,
                    total: 7,
                    fresh_hits: 7,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        // 26 hours ago: outside all windows
        push_record(
            &m,
            MinuteRecord {
                bucket: TimeSeriesBucket {
                    minute_ts: current_min - 1560 * 60,
                    bucket_secs: 60,
                    total: 100,
                    fresh_hits: 100,
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let r15 = m.timeseries_range_at("15m", now);
        assert_eq!(r15.range, "15m");
        assert_eq!(r15.buckets.len(), 15);
        assert_eq!(r15.summary.total, 10);
        assert_eq!(r15.summary.cache_hits, 8);
        assert_eq!(r15.summary.timeouts, 1);
        assert_eq!(r15.summary.prefetch_refreshes, 3);
        assert!((r15.summary.overall_fast_rate - 80.0).abs() < 0.01);
        assert!(r15.summary.p99_latency_ms >= 150.0);
        assert!(r15.summary.p50_latency_ms <= r15.summary.p90_latency_ms);

        let r30 = m.timeseries_range_at("30m", now);
        assert_eq!(r30.buckets.len(), 30);
        assert_eq!(r30.summary.total, 14);
        assert_eq!(r30.summary.errors, 1);
        assert_eq!(r30.summary.prefetch_refreshes, 4);
        assert!((r30.summary.cache_hit_rate - (11.0 / 14.0 * 100.0)).abs() < 0.01);

        let r1h = m.timeseries_range_at("1h", now);
        assert_eq!(r1h.buckets.len(), 30);
        assert_eq!(r1h.summary.bucket_secs, 120);
        assert_eq!(r1h.summary.total, 17);
        assert_eq!(r1h.summary.blocked, 2);

        let r6h = m.timeseries_range_at("6h", now);
        assert_eq!(r6h.buckets.len(), 36);
        assert_eq!(r6h.summary.bucket_secs, 600);
        assert_eq!(r6h.summary.total, 22);
        assert_eq!(r6h.summary.stale_hits, 7);

        let r24h = m.timeseries_range_at("24h", now);
        assert_eq!(r24h.buckets.len(), 48);
        assert_eq!(r24h.summary.bucket_secs, 1800);
        assert_eq!(r24h.summary.total, 29);
        assert_eq!(r24h.summary.fresh_hits, 14);
        assert_eq!(r24h.summary.cache_hits, 21);
        assert_eq!(r24h.summary.upstream, 2);
        assert_eq!(r24h.summary.timeouts, 1);
        assert_eq!(r24h.summary.errors, 1);
    }
}
