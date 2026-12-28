import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Save, Trash2 } from 'lucide-react';
import { apiFetch, formatDuration } from '../api';
import type { CacheEntryView, CacheListResponse } from '../api';
import { useI18n } from '../i18n';
import type { MessageKey } from '../i18n/zh';

interface Props {
  refreshTick: number;
}

const STATE_FILTERS: { key: string; labelKey: MessageKey }[] = [
  { key: 'all', labelKey: 'cache.filter.all' },
  { key: 'fresh', labelKey: 'cache.filter.fresh' },
  { key: 'stale', labelKey: 'cache.filter.stale' },
  { key: 'negative', labelKey: 'cache.filter.negative' },
];

export const CacheInspector: React.FC<Props> = ({ refreshTick }) => {
  const { t } = useI18n();
  const [data, setData] = useState<CacheListResponse | null>(null);
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState('all');
  const [offset, setOffset] = useState(0);
  const [notice, setNotice] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const limit = 40;

  const load = useCallback(() => {
    const params = new URLSearchParams({
      offset: String(offset),
      limit: String(limit),
    });
    if (search.trim()) params.set('search', search.trim());
    if (stateFilter !== 'all') params.set('state', stateFilter);

    apiFetch<CacheListResponse>(`/api/cache?${params.toString()}`)
      .then((res) => setData(res))
      .catch((e: Error) => setNotice({ kind: 'error', text: e.message }));
  }, [offset, search, stateFilter]);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  const runAction = async (
    url: string,
    noticeKey: 'cache.notice.persist' | 'cache.notice.prune' | 'cache.notice.flush',
  ) => {
    try {
      const res = await apiFetch<{ count?: number; message: string }>(url, { method: 'POST' });
      const text =
        typeof res.count === 'number'
          ? noticeKey === 'cache.notice.persist'
            ? t('cache.notice.persisted', { count: res.count })
            : noticeKey === 'cache.notice.prune'
              ? t('cache.notice.pruned', { count: res.count })
              : t('cache.notice.flushed', { count: res.count })
          : res.message;
      setNotice({ kind: 'success', text });
      load();
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    }
  };

  const refreshEntry = async (item: CacheEntryView) => {
    const k = `${item.domain}:${item.qtype}`;
    setBusyKey(k);
    try {
      await apiFetch<{ message: string }>('/api/cache/refresh', {
        method: 'POST',
        body: JSON.stringify({ domain: item.domain, qtype: item.qtype, qclass: item.qclass }),
      });
      setNotice({
        kind: 'success',
        text: t('cache.notice.refreshed', { domain: item.domain, qtype: item.qtype }),
      });
      load();
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusyKey(null);
    }
  };

  const deleteEntry = async (item: CacheEntryView) => {
    const params = new URLSearchParams({
      domain: item.domain,
      qtype: String(item.qtype),
      qclass: String(item.qclass),
    });
    try {
      await apiFetch(`/api/cache/entry?${params.toString()}`, { method: 'DELETE' });
      load();
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    }
  };

  const stats = data?.stats;

  return (
    <>
      {stats && (
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-top"><span>{t('cache.kpi.total')}</span></div>
            <div className="kpi-value">{stats.total_entries.toLocaleString()}</div>
            <div className="kpi-meta tabular">
              <span>{t('cache.kpi.capacity', { count: stats.capacity.toLocaleString() })}</span>
              <span>{stats.usage_percent.toFixed(1)}%</span>
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><span>{t('cache.kpi.fresh')}</span></div>
            <div className="kpi-value" style={{ color: 'var(--success)' }}>{stats.fresh_entries.toLocaleString()}</div>
            <div className="kpi-meta"><span>{t('cache.kpi.freshDesc')}</span></div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><span>{t('cache.kpi.stale')}</span></div>
            <div className="kpi-value" style={{ color: 'var(--amber)' }}>{stats.stale_entries.toLocaleString()}</div>
            <div className="kpi-meta"><span>{t('cache.kpi.staleDesc')}</span></div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><span>{t('cache.kpi.negInflight')}</span></div>
            <div className="kpi-value">{stats.negative_entries} / {stats.in_flight_refreshes}</div>
            <div className="kpi-meta"><span>{t('cache.kpi.negInflightDesc')}</span></div>
          </div>
        </div>
      )}

      {notice && (
        <div className={`alert ${notice.kind === 'success' ? 'alert-success' : 'alert-error'}`}>
          {notice.text}
        </div>
      )}

      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <div className="toolbar">
            <input
              className="input"
              placeholder={t('cache.searchPlaceholder')}
              value={search}
              onChange={(e) => {
                setOffset(0);
                setSearch(e.target.value);
              }}
              style={{ width: 220 }}
            />
            <div className="filter-pills">
              {STATE_FILTERS.map((f) => (
                <button
                  key={f.key}
                  className={`pill ${stateFilter === f.key ? 'active' : ''}`}
                  onClick={() => {
                    setOffset(0);
                    setStateFilter(f.key);
                  }}
                >
                  {t(f.labelKey)}
                </button>
              ))}
            </div>
          </div>

          <div className="toolbar">
            <button className="btn btn-sm" onClick={() => runAction('/api/cache/persist', 'cache.notice.persist')}>
              <Save size={14} /> {t('cache.action.persist')}
            </button>
            <button className="btn btn-sm" onClick={() => runAction('/api/cache/prune', 'cache.notice.prune')}>
              {t('cache.action.prune')}
            </button>
            <button
              className="btn btn-sm btn-danger"
              onClick={() => {
                if (window.confirm(t('cache.confirmFlush'))) {
                  runAction('/api/cache/flush', 'cache.notice.flush');
                }
              }}
            >
              <Trash2 size={14} /> {t('cache.action.flush')}
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('cache.col.domain')}</th>
                <th>{t('cache.col.type')}</th>
                <th>{t('cache.col.state')}</th>
                <th>{t('cache.col.ttl')}</th>
                <th>{t('cache.col.staleWindow')}</th>
                <th>{t('cache.col.hits')}</th>
                <th>{t('cache.col.route')}</th>
                <th>{t('cache.col.answer')}</th>
                <th>{t('cache.col.actions')}</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                    {t('cache.empty')}
                  </td>
                </tr>
              ) : (
                data.items.map((item) => {
                  const key = `${item.domain}:${item.qtype}`;
                  return (
                    <tr key={key}>
                      <td className="mono cell-ellipsis" title={item.domain}>{item.domain}</td>
                      <td><span className="badge badge-neutral mono">{item.qtype_name}</span></td>
                      <td>
                        {item.state === 'fresh' ? (
                          <span className="badge badge-fresh">Fresh</span>
                        ) : item.state === 'stale' ? (
                          <span className="badge badge-stale">Stale</span>
                        ) : (
                          <span className="badge badge-error">Expired</span>
                        )}
                      </td>
                      <td className="mono tabular">
                        {item.remaining_ttl > 0
                          ? formatDuration(item.remaining_ttl)
                          : `-${formatDuration(Math.abs(item.remaining_ttl))}`}
                      </td>
                      <td className="mono tabular">{formatDuration(item.stale_remaining_secs)}</td>
                      <td className="mono tabular" style={{ fontWeight: 600 }}>{item.hit_count}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{item.route_tag}</td>
                      <td className="mono cell-ellipsis" style={{ maxWidth: 200, fontSize: 12 }} title={item.answer_summary}>
                        {item.answer_summary}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'inline-flex', gap: 4 }}>
                          <button
                            className="btn btn-sm"
                            disabled={busyKey === key}
                            onClick={() => refreshEntry(item)}
                            title={t('cache.row.refreshTitle')}
                          >
                            <RefreshCw size={12} /> {t('cache.row.refresh')}
                          </button>
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={() => deleteEntry(item)}
                            title={t('cache.row.deleteTitle')}
                            aria-label={t('cache.row.deleteTitle')}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {data && data.total > limit && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12 }}>
            <span className="card-sub tabular">
              {t('cache.page.summary', {
                total: data.total,
                start: offset + 1,
                end: Math.min(offset + limit, data.total),
              })}
            </span>
            <div style={{ display: 'flex', gap: 6 }}>
              <button className="btn btn-sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
                {t('cache.page.prev')}
              </button>
              <button
                className="btn btn-sm"
                disabled={offset + limit >= data.total}
                onClick={() => setOffset(offset + limit)}
              >
                {t('cache.page.next')}
              </button>
            </div>
          </div>
        )}
      </div>
    </>
  );
};
