import React, { useEffect, useState } from 'react';
import { apiFetch, formatTime } from '../api';
import type { QueryLogEntry } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n';
import type { MessageKey } from '../i18n/zh';

interface Props {
  refreshTick: number;
}

const STATUS_FILTERS: { key: string; labelKey: MessageKey }[] = [
  { key: 'all', labelKey: 'logs.filter.all' },
  { key: 'cache', labelKey: 'logs.filter.cache' },
  { key: 'fresh_hit', labelKey: 'logs.filter.fresh' },
  { key: 'stale_hit', labelKey: 'logs.filter.stale' },
  { key: 'local_or_blocked', labelKey: 'logs.filter.localOrBlocked' },
  { key: 'upstream', labelKey: 'logs.filter.upstream' },
  { key: 'timeout', labelKey: 'logs.filter.timeout' },
  { key: 'error', labelKey: 'logs.filter.error' },
];

export const QueryLogs: React.FC<Props> = ({ refreshTick }) => {
  const { locale, t } = useI18n();
  const [logs, setLogs] = useState<QueryLogEntry[]>([]);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('all');
  const [qtype, setQtype] = useState('ALL');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const params = new URLSearchParams({ limit: '200' });
    if (search.trim()) params.set('search', search.trim());
    if (status !== 'all') params.set('status', status);
    if (qtype !== 'ALL') params.set('qtype', qtype);

    apiFetch<QueryLogEntry[]>(`/api/logs?${params.toString()}`)
      .then((res) => {
        if (!active) return;
        setLogs(res);
        setError(null);
      })
      .catch((e: Error) => {
        if (!active) return;
        setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [refreshTick, search, status, qtype]);

  return (
    <div className="card">
      <div className="card-header" style={{ flexWrap: 'wrap' }}>
        <div>
          <h2 className="card-title">{t('logs.title')}</h2>
          <div className="card-sub">{t('logs.sub', { count: logs.length })}</div>
        </div>
        <div className="toolbar">
          <input
            className="input"
            placeholder={t('logs.searchPlaceholder')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: 220 }}
          />
          <select className="select" value={qtype} onChange={(e) => setQtype(e.target.value)}>
            <option value="ALL">{t('logs.allTypes')}</option>
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="HTTPS">HTTPS</option>
            <option value="CNAME">CNAME</option>
            <option value="TXT">TXT</option>
            <option value="PTR">PTR</option>
            <option value="MX">MX</option>
          </select>
        </div>
      </div>

      <div className="filter-pills" style={{ marginBottom: 12 }}>
        {STATUS_FILTERS.map((f) => (
          <button
            key={f.key}
            className={`pill ${status === f.key ? 'active' : ''}`}
            onClick={() => setStatus(f.key)}
          >
            {t(f.labelKey)}
          </button>
        ))}
      </div>

      {error && <div className="alert alert-error" style={{ marginBottom: 12 }}>{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('logs.col.time')}</th>
              <th>{t('logs.col.client')}</th>
              <th>{t('logs.col.domain')}</th>
              <th>{t('logs.col.type')}</th>
              <th>{t('logs.col.status')}</th>
              <th>{t('logs.col.rule')}</th>
              <th>{t('logs.col.upstream')}</th>
              <th>{t('logs.col.answer')}</th>
              <th>{t('logs.col.ttl')}</th>
              <th>{t('logs.col.latency')}</th>
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 ? (
              <tr>
                <td colSpan={10} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                  {t('logs.empty')}
                </td>
              </tr>
            ) : (
              logs.map((row) => (
                <tr key={row.id}>
                  <td className="mono tabular" style={{ whiteSpace: 'nowrap' }}>
                    {formatTime(row.timestamp, locale)}
                  </td>
                  <td className="mono">{row.client_ip}</td>
                  <td className="mono cell-ellipsis" title={row.domain}>{row.domain}</td>
                  <td><span className="badge badge-neutral mono">{row.qtype}</span></td>
                  <td><StatusBadge status={row.status} /></td>
                  <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{row.rule}</td>
                  <td className="mono cell-ellipsis" style={{ maxWidth: 160, fontSize: 12 }}>{row.upstream ?? '-'}</td>
                  <td className="mono cell-ellipsis" style={{ maxWidth: 200, fontSize: 12 }} title={row.answers}>{row.answers}</td>
                  <td className="tabular mono">{row.ttl}s</td>
                  <td className="tabular mono">{row.latency_ms.toFixed(2)}ms</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
