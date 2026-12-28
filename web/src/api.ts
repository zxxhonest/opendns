export interface OverviewMetrics {
  uptime_secs: number;
  qps: number;
  total_queries: number;
  fresh_hits: number;
  stale_hits: number;
  local_hits: number;
  blocked_queries: number;
  misses: number;
  timeouts: number;
  errors: number;
  prefetch_refreshes: number;
  cache_hit_rate: number;
  overall_fast_rate: number;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p90_latency_ms: number;
  p99_latency_ms: number;
  avg_cache_latency_ms: number;
  avg_upstream_latency_ms: number;
}

export interface CacheStats {
  total_entries: number;
  fresh_entries: number;
  stale_entries: number;
  negative_entries: number;
  in_flight_refreshes: number;
  capacity: number;
  usage_percent: number;
}

export interface OverviewResponse {
  metrics: OverviewMetrics;
  cache: CacheStats;
  optimistic_cache: boolean;
  prefetch: boolean;
  serve_stale_ttl: number;
  upstream_strategy: string;
  dns_port: number;
  listen_addresses: string[];
  config_path: string;
  version: string;
}

export type TimeRange = '15m' | '30m' | '1h' | '6h' | '24h' | 'all';

export interface TimeSeriesBucket {
  minute_ts: number;
  bucket_secs: number;
  total: number;
  fresh_hits: number;
  stale_hits: number;
  local_hits: number;
  blocked: number;
  misses: number;
  timeouts: number;
  errors: number;
}

export interface WindowedSummary {
  range: string;
  range_secs: number;
  bucket_secs: number;
  total: number;
  cache_hits: number;
  fresh_hits: number;
  stale_hits: number;
  local_hits: number;
  blocked: number;
  upstream: number;
  timeouts: number;
  errors: number;
  cache_hit_rate: number;
  overall_fast_rate: number;
  prefetch_refreshes: number;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p90_latency_ms: number;
  p99_latency_ms: number;
  avg_cache_latency_ms: number;
  avg_upstream_latency_ms: number;
  avg_qps: number;
}

export interface TimeSeriesResponse {
  range: string;
  summary: WindowedSummary;
  buckets: TimeSeriesBucket[];
}

export interface TopItem {
  name: string;
  count: number;
}

export interface TopStats {
  domains: TopItem[];
  blocked_domains: TopItem[];
  clients: TopItem[];
}

export type QueryStatus =
  | 'fresh_hit'
  | 'stale_hit'
  | 'local'
  | 'blocked'
  | 'upstream'
  | 'timeout'
  | 'error';

export interface QueryLogEntry {
  id: number;
  timestamp: number;
  client_ip: string;
  domain: string;
  qtype: string;
  status: QueryStatus;
  rule: string;
  upstream: string | null;
  answers: string;
  latency_ms: number;
  ttl: number;
}

export interface CacheEntryView {
  domain: string;
  qtype: number;
  qtype_name: string;
  qclass: number;
  state: 'fresh' | 'stale' | 'expired';
  rcode: number;
  original_ttl: number;
  remaining_ttl: number;
  stale_remaining_secs: number;
  hit_count: number;
  last_accessed: number;
  inserted_at: number;
  route_tag: string;
  upstream: string;
  is_negative: boolean;
  answer_summary: string;
}

export interface CacheListResponse {
  total: number;
  offset: number;
  limit: number;
  stats: CacheStats;
  items: CacheEntryView[];
}

export interface UpstreamServerSnapshot {
  id: string;
  raw: string;
  group: string;
  protocol: string;
  queries: number;
  successes: number;
  failures: number;
  timeouts: number;
  ewma_latency_ms: number;
  success_rate: number;
  consecutive_failures: number;
  healthy: boolean;
  last_error: string | null;
}

export interface UpstreamGroupSnapshot {
  name: string;
  servers: UpstreamServerSnapshot[];
}

export interface UpstreamsResponse {
  strategy: string;
  timeout_ms: number;
  groups: UpstreamGroupSnapshot[];
}

export interface UpstreamProbeResult {
  id: string;
  ok: boolean;
  latency_ms: number;
  rcode?: string | null;
  answers: string[];
  error?: string | null;
}

export interface RuleSummary {
  hosts_count: number;
  hosts_files: string[];
  address_rules_count: number;
  domain_server_rules_count: number;
  blocklist_blocked_count: number;
  blocklist_allowed_count: number;
  blocklist_files: string[];
  geosite_sources: string[];
  geosite_categories: { tag: string; rule_count: number }[];
  geosite_route_rules: { tag: string; action: { type: string; value?: unknown } }[];
  address_rules: { target: string; action: { type: string; value?: unknown } }[];
  domain_server_rules: { target: string; forward: { type: string; value?: string } }[];
}

export interface TestQueryResult {
  domain: string;
  qtype: string;
  decision: string;
  rule: string;
  route_tag: string;
  cache_state: string;
  upstream: string | null;
  answers: string;
  ttl: number;
  latency_ms: number;
  error: string | null;
}

export interface ConfigResponse {
  path: string;
  exists: boolean;
  content: string;
}

export interface ConfigError {
  file: string | null;
  line: number;
  message: string;
}

export interface ConfigValidationResponse {
  valid: boolean;
  errors: ConfigError[];
  warnings: string[];
}

export interface DhcpStatus {
  enabled: boolean;
  phase: string;
  message: string;
  parsed_ranges: string[];
  parsed_hosts: string[];
  parsed_options: string[];
  lease_file: string | null;
}

export async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const token = localStorage.getItem('opendns_token');
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...((init?.headers as Record<string, string>) || {}),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const res = await fetch(url, { ...init, headers });
  const data = (await res.json()) as T & { error?: string; message?: string };
  if (!res.ok) {
    const errMsg = data?.error || data?.message || `HTTP ${res.status}`;
    throw Object.assign(new Error(errMsg), { data, status: res.status });
  }
  return data;
}

export function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function formatTime(ts: number, locale: 'zh' | 'en' = 'zh'): string {
  return new Date(ts * 1000).toLocaleTimeString(locale === 'zh' ? 'zh-CN' : 'en-US', {
    hour12: false,
  });
}

export function formatDuration(secs: number): string {
  if (secs <= 0) return '0s';
  if (secs >= 86400) return `${(secs / 86400).toFixed(1)}d`;
  if (secs >= 3600) return `${(secs / 3600).toFixed(1)}h`;
  if (secs >= 60) return `${Math.floor(secs / 60)}m${secs % 60}s`;
  return `${secs}s`;
}
