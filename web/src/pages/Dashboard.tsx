import React, { useEffect, useState } from 'react';
import { Activity, Database, Gauge, Zap } from 'lucide-react';
import { apiFetch, formatDuration } from '../api';
import type { OverviewResponse, TimeRange, TimeSeriesResponse, TopStats } from '../api';
import { ReturnTypeChart } from '../components/ReturnTypeChart';
import type { ReturnTypeSlice } from '../components/ReturnTypeChart';
import { TimeSeriesChart } from '../components/TimeSeriesChart';
import { useI18n } from '../i18n';
import type { MessageKey } from '../i18n/zh';

interface Props {
  refreshTick: number;
}

const TIME_RANGES: { key: TimeRange; labelKey: MessageKey; titleKey: MessageKey }[] = [
  { key: '15m', labelKey: 'range.15m', titleKey: 'range.15m.title' },
  { key: '30m', labelKey: 'range.30m', titleKey: 'range.30m.title' },
  { key: '1h', labelKey: 'range.1h', titleKey: 'range.1h.title' },
  { key: '6h', labelKey: 'range.6h', titleKey: 'range.6h.title' },
  { key: '24h', labelKey: 'range.24h', titleKey: 'range.24h.title' },
  { key: 'all', labelKey: 'range.all', titleKey: 'range.all.title' },
];

function formatMs(val: number): string {
  if (val >= 1000) return `${(val / 1000).toFixed(2)} s`;
  if (val >= 100) return `${val.toFixed(0)} ms`;
  if (val >= 10) return `${val.toFixed(1)} ms`;
  return `${val.toFixed(2)} ms`;
}

export const Dashboard: React.FC<Props> = ({ refreshTick }) => {
  const { t } = useI18n();
  const [range, setRange] = useState<TimeRange>('30m');
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [seriesResp, setSeriesResp] = useState<TimeSeriesResponse | null>(null);
  const [top, setTop] = useState<TopStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<OverviewResponse>('/api/overview'),
      apiFetch<TimeSeriesResponse>(`/api/timeseries?range=${range}`),
      apiFetch<TopStats>('/api/top?limit=8'),
    ])
      .then(([ov, ts, tp]) => {
        if (!active) return;
        setOverview(ov);
        setSeriesResp(ts);
        setTop(tp);
        setError(null);
      })
      .catch((e: Error) => {
        if (!active) return;
        setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [refreshTick, range]);

  if (error) {
    return <div className="alert alert-error">{t('dash.loadError', { error })}</div>;
  }

  if (!overview) {
    return <div className="card card-sub">{t('dash.loading')}</div>;
  }

  const m = overview.metrics;
  const c = overview.cache;
  const win = seriesResp?.summary;
  const activeRangeMeta = TIME_RANGES.find((r) => r.key === range) ?? TIME_RANGES[1];
  const activeRangeTitle = t(activeRangeMeta.titleKey);

  // Unified timeframe metrics powering Row 1 KPIs + Row 2 charts
  const stats = win ?? {
    total: m.total_queries,
    cache_hits: m.fresh_hits + m.stale_hits,
    fresh_hits: m.fresh_hits,
    stale_hits: m.stale_hits,
    local_hits: m.local_hits,
    blocked: m.blocked_queries,
    upstream: m.misses,
    timeouts: m.timeouts,
    errors: m.errors,
    cache_hit_rate: m.cache_hit_rate,
    overall_fast_rate: m.overall_fast_rate,
    prefetch_refreshes: m.prefetch_refreshes,
    avg_latency_ms: m.avg_latency_ms,
    p50_latency_ms: m.p50_latency_ms,
    p90_latency_ms: m.p90_latency_ms,
    p99_latency_ms: m.p99_latency_ms,
    avg_cache_latency_ms: m.avg_cache_latency_ms,
    avg_upstream_latency_ms: m.avg_upstream_latency_ms,
    avg_qps: m.qps,
  };

  const totalDenom = Math.max(1, stats.total);
  const freshPct = (stats.fresh_hits / totalDenom) * 100;
  const stalePct = (stats.stale_hits / totalDenom) * 100;
  const localPct = (stats.local_hits / totalDenom) * 100;

  const returnSlices: ReturnTypeSlice[] = [
    {
      key: 'cache',
      label: t('dash.return.cache'),
      count: stats.cache_hits,
      color: 'var(--success)',
      sub: `Fresh ${stats.fresh_hits} · Stale ${stats.stale_hits}`,
    },
    {
      key: 'upstream',
      label: t('dash.return.upstream'),
      count: stats.upstream,
      color: 'var(--purple)',
    },
    {
      key: 'local',
      label: t('dash.return.local'),
      count: stats.local_hits,
      color: 'var(--info)',
    },
    {
      key: 'blocked',
      label: t('dash.return.blocked'),
      count: stats.blocked,
      color: 'var(--danger)',
    },
    {
      key: 'timeout',
      label: t('dash.return.timeout'),
      count: stats.timeouts,
      color: 'var(--orange)',
    },
    {
      key: 'error',
      label: t('dash.return.error'),
      count: stats.errors,
      color: '#991b1b',
    },
  ];

  const trendTitle =
    range === 'all' ? t('dash.trend.title24h') : t('dash.trend.title', { range: activeRangeTitle });

  return (
    <>
      {/* Top Control Strip: inline status badges + unified timeframe selector */}
      <div className="dash-header-bar">
        <div className="dash-meta-strip">
          <span className={`badge ${overview.optimistic_cache ? 'badge-fresh' : 'badge-neutral'}`}>
            {t('dash.serveStale', {
              value: overview.optimistic_cache ? formatDuration(overview.serve_stale_ttl) : t('app.off'),
            })}
          </span>
          <span className={`badge ${overview.prefetch ? 'badge-local' : 'badge-neutral'}`}>
            {t('dash.prefetch', { value: overview.prefetch ? t('app.on') : t('app.off') })}
          </span>
          <span className="badge badge-neutral mono">
            {t('dash.strategy', { value: overview.upstream_strategy })}
          </span>
          <span className="badge badge-neutral mono">:{overview.dns_port}</span>
          <span className="badge badge-neutral tabular">
            {t('dash.inflight', { count: c.in_flight_refreshes })}
          </span>
        </div>

        <div className="segmented" role="tablist" aria-label={t('range.aria')}>
          {TIME_RANGES.map((r) => (
            <button
              key={r.key}
              type="button"
              role="tab"
              aria-selected={range === r.key}
              className={`segmented-btn ${range === r.key ? 'active' : ''}`}
              onClick={() => setRange(r.key)}
            >
              {t(r.labelKey)}
            </button>
          ))}
        </div>
      </div>

      {/* Row 1: 4 Timeframe-Synchronized KPI Cards */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-top">
            <span>{t('dash.kpi.hitRate', { range: activeRangeTitle })}</span>
            <Gauge size={16} color="var(--success)" />
          </div>
          <div
            className="kpi-value"
            style={{ color: stats.total === 0 ? 'var(--text)' : 'var(--success)' }}
          >
            {stats.cache_hit_rate.toFixed(1)}%
          </div>
          <div
            className="progress-track"
            title={t('dash.kpi.hitRateTitle', {
              fresh: freshPct.toFixed(1),
              stale: stalePct.toFixed(1),
              local: localPct.toFixed(1),
            })}
          >
            <div className="progress-fill" style={{ width: `${freshPct}%`, background: 'var(--success)' }} />
            <div className="progress-fill" style={{ width: `${stalePct}%`, background: 'var(--amber)' }} />
            <div className="progress-fill" style={{ width: `${localPct}%`, background: 'var(--info)' }} />
          </div>
          <div className="kpi-meta tabular">
            <span>Fresh {stats.fresh_hits} · Stale {stats.stale_hits} · Local {stats.local_hits}</span>
            <span>{t('dash.kpi.fastRate', { value: stats.overall_fast_rate.toFixed(1) })}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span>{t('dash.kpi.totalQueries', { range: activeRangeTitle })}</span>
            <Activity size={16} color="var(--info)" />
          </div>
          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8 }}>
            <div className="kpi-value">{stats.total.toLocaleString()}</div>
            <span className="badge badge-local tabular">
              {range === 'all'
                ? t('dash.kpi.qpsRealtime', { value: stats.avg_qps.toFixed(2) })
                : t('dash.kpi.qpsAvg', { value: stats.avg_qps.toFixed(2) })}
            </span>
          </div>
          <div className="kpi-meta tabular">
            <span>{t('dash.kpi.cacheCount', { count: stats.cache_hits.toLocaleString() })}</span>
            <span>{t('dash.kpi.upstreamCount', { count: stats.upstream.toLocaleString() })}</span>
          </div>
          <div className="kpi-meta tabular">
            <span>{t('dash.kpi.blockedLocal', { blocked: stats.blocked, local: stats.local_hits })}</span>
            <span>
              <span style={{ color: stats.timeouts > 0 ? 'var(--orange)' : 'var(--text-muted)' }}>
                {t('dash.kpi.timeoutCount', { count: stats.timeouts })}
              </span>
              {' · '}
              <span style={{ color: stats.errors > 0 ? 'var(--danger)' : 'var(--text-muted)' }}>
                {t('dash.kpi.errorCount', { count: stats.errors })}
              </span>
            </span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span>{t('dash.kpi.latency', { range: activeRangeTitle })}</span>
            <Zap size={16} color="var(--amber)" />
          </div>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
            <div className="kpi-value">{formatMs(stats.p50_latency_ms)}</div>
            <span className="badge badge-fresh">P50</span>
            <span className="card-sub tabular" style={{ marginLeft: 'auto' }}>
              {t('dash.kpi.mean', { value: formatMs(stats.avg_latency_ms) })}
            </span>
          </div>
          <div className="latency-percentiles">
            <div className="latency-chip p50">
              <span className="latency-chip-label">P50</span>
              <span className="latency-chip-value">{formatMs(stats.p50_latency_ms)}</span>
            </div>
            <div className="latency-chip p90">
              <span className="latency-chip-label">P90</span>
              <span className="latency-chip-value">{formatMs(stats.p90_latency_ms)}</span>
            </div>
            <div className="latency-chip p99">
              <span className="latency-chip-label">P99</span>
              <span className="latency-chip-value">{formatMs(stats.p99_latency_ms)}</span>
            </div>
          </div>
          <div className="kpi-meta tabular">
            <span style={{ color: 'var(--success)' }}>
              {t('dash.kpi.cacheLatency', { value: formatMs(stats.avg_cache_latency_ms) })}
            </span>
            <span style={{ color: 'var(--purple)' }}>
              {t('dash.kpi.upstreamLatency', { value: formatMs(stats.avg_upstream_latency_ms) })}
            </span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span>{t('dash.kpi.cachePool')}</span>
            <Database size={16} color="var(--purple)" />
          </div>
          <div className="kpi-value">
            {c.total_entries.toLocaleString()}{' '}
            <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--text-muted)' }}>
              / {c.capacity.toLocaleString()}
            </span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${c.usage_percent}%`, background: 'var(--primary)' }} />
          </div>
          <div className="kpi-meta tabular">
            <span>Fresh {c.fresh_entries} · Stale {c.stale_entries}</span>
            <span>{t('dash.kpi.prefetchCount', { count: stats.prefetch_refreshes })}</span>
          </div>
        </div>
      </div>

      {/* Row 2: Asymmetric Analytics Grid (Trend + 10x10 Waffle) */}
      <div className="analytics-grid">
        <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
          <div className="card-header" style={{ flexWrap: 'wrap' }}>
            <div>
              <h2 className="card-title">{trendTitle}</h2>
              <div className="card-sub">
                {t('dash.trend.sub', { bucket: win ? formatDuration(win.bucket_secs) : '1m' })}
              </div>
            </div>
            <div className="legend" style={{ gap: 10 }}>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--success)' }} />{t('dash.legend.fresh')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--amber)' }} />{t('dash.legend.stale')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--info)' }} />{t('dash.legend.local')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--danger)' }} />{t('dash.legend.blocked')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--purple)' }} />{t('dash.legend.upstream')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: 'var(--orange)' }} />{t('dash.legend.timeout')}</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: '#991b1b' }} />{t('dash.legend.error')}</span>
            </div>
          </div>
          <TimeSeriesChart data={seriesResp?.buckets ?? []} />
        </div>

        <ReturnTypeChart
          slices={returnSlices}
          total={stats.total}
          rangeLabel={activeRangeTitle}
        />
      </div>

      {/* Row 3: Top Lists */}
      <div className="grid-3">
        <TopListCard title={t('dash.top.domains')} empty={t('dash.top.domainsEmpty')} items={top?.domains ?? []} />
        <TopListCard title={t('dash.top.blocked')} empty={t('dash.top.blockedEmpty')} items={top?.blocked_domains ?? []} danger />
        <TopListCard title={t('dash.top.clients')} empty={t('dash.top.clientsEmpty')} items={top?.clients ?? []} />
      </div>
    </>
  );
};

const TopListCard: React.FC<{
  title: string;
  empty: string;
  items: { name: string; count: number }[];
  danger?: boolean;
}> = ({ title, empty, items, danger }) => {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">{title}</h3>
      </div>
      {items.length === 0 ? (
        <div className="card-sub">{empty}</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {items.map((it) => (
            <div key={it.name} style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, gap: 8 }}>
                <span className="mono cell-ellipsis">{it.name}</span>
                <span className="tabular" style={{ fontWeight: 600 }}>{it.count}</span>
              </div>
              <div className="progress-track" style={{ height: 5 }}>
                <div
                  className="progress-fill"
                  style={{
                    width: `${(it.count / max) * 100}%`,
                    background: danger ? 'var(--danger)' : 'var(--primary)',
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
