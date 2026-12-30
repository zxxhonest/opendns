import React, { useEffect, useState } from 'react';
import { Globe, Play, Radio, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../api';
import type { RuleSummary, TestQueryResult, UpstreamProbeResult, UpstreamsResponse } from '../api';
import { useI18n } from '../i18n';

interface Props {
  refreshTick: number;
}

export const UpstreamsRouting: React.FC<Props> = ({ refreshTick }) => {
  const { t } = useI18n();
  const [upstreams, setUpstreams] = useState<UpstreamsResponse | null>(null);
  const [rules, setRules] = useState<RuleSummary | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, UpstreamProbeResult>>({});
  const [probingId, setProbingId] = useState<string | null>(null);

  const [testDomain, setTestDomain] = useState('www.baidu.com');
  const [testQtype, setTestQtype] = useState('A');
  const [testResult, setTestResult] = useState<TestQueryResult | null>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    Promise.all([
      apiFetch<UpstreamsResponse>('/api/upstreams'),
      apiFetch<RuleSummary>('/api/rules'),
    ])
      .then(([u, r]) => {
        setUpstreams(u);
        setRules(r);
      })
      .catch(() => {});
  }, [refreshTick]);

  const probe = async (id: string) => {
    setProbingId(id);
    try {
      const res = await apiFetch<UpstreamProbeResult>('/api/upstreams/probe', {
        method: 'POST',
        body: JSON.stringify({ id }),
      });
      setProbeResults((prev) => ({ ...prev, [id]: res }));
    } catch (e) {
      setProbeResults((prev) => ({
        ...prev,
        [id]: { id, ok: false, latency_ms: 0, answers: [], error: (e as Error).message },
      }));
    } finally {
      setProbingId(null);
    }
  };

  const runTestQuery = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testDomain.trim()) return;
    setTesting(true);
    try {
      const res = await apiFetch<TestQueryResult>('/api/test-query', {
        method: 'POST',
        body: JSON.stringify({ domain: testDomain.trim(), qtype: testQtype }),
      });
      setTestResult(res);
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      {/* Interactive Route & DNS Tester */}
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Play size={15} color="var(--primary)" /> {t('routing.tester.title')}
            </h2>
            <div className="card-sub">{t('routing.tester.sub')}</div>
          </div>
        </div>
        <form onSubmit={runTestQuery} className="toolbar">
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 220 }}
            value={testDomain}
            onChange={(e) => setTestDomain(e.target.value)}
            placeholder={t('routing.tester.placeholder')}
          />
          <select className="select" value={testQtype} onChange={(e) => setTestQtype(e.target.value)}>
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="CNAME">CNAME</option>
            <option value="TXT">TXT</option>
            <option value="PTR">PTR</option>
          </select>
          <button className="btn btn-primary" type="submit" disabled={testing}>
            {testing ? t('routing.tester.running') : t('routing.tester.run')}
          </button>
        </form>

        {testResult && (
          <div
            style={{
              marginTop: 12,
              padding: 12,
              borderRadius: 'var(--radius)',
              border: '1px solid var(--border)',
              background: 'var(--surface-muted)',
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
              gap: 10,
              fontSize: 13,
            }}
          >
            <div><span className="card-sub">{t('routing.tester.decision')}</span><strong>{testResult.decision}</strong></div>
            <div><span className="card-sub">{t('routing.tester.rule')}</span><span className="mono">{testResult.rule}</span></div>
            <div><span className="card-sub">{t('routing.tester.route')}</span><span className="mono">{testResult.route_tag}</span></div>
            <div><span className="card-sub">{t('routing.tester.cacheState')}</span><span className="mono">{testResult.cache_state}</span></div>
            <div><span className="card-sub">{t('routing.tester.upstream')}</span><span className="mono">{testResult.upstream ?? '-'}</span></div>
            <div><span className="card-sub">{t('routing.tester.latencyTtl')}</span><span className="mono tabular">{testResult.latency_ms.toFixed(2)}ms / {testResult.ttl}s</span></div>
            <div style={{ gridColumn: '1 / -1' }}>
              <span className="card-sub">{t('routing.tester.answer')}</span>
              <span className="mono">
                {testResult.error ? t('routing.tester.error', { error: testResult.error }) : testResult.answers}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Upstream Groups */}
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Radio size={15} color="var(--success)" /> {t('routing.upstreams.title')}
            </h2>
            <div className="card-sub">
              {t('routing.upstreams.sub', {
                strategy: upstreams?.strategy ?? '-',
                timeout: upstreams?.timeout_ms ?? '-',
              })}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {(upstreams?.groups ?? []).map((group) => (
            <div key={group.name} style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius)', overflow: 'hidden' }}>
              <div
                style={{
                  padding: '8px 12px',
                  background: 'var(--surface-muted)',
                  borderBottom: '1px solid var(--border)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                }}
              >
                <span className="mono" style={{ fontWeight: 600 }}>@{group.name}</span>
                <span className="card-sub">{t('routing.upstreams.count', { count: group.servers.length })}</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t('routing.col.status')}</th>
                      <th>{t('routing.col.protocol')}</th>
                      <th>{t('routing.col.address')}</th>
                      <th>{t('routing.col.ewma')}</th>
                      <th>{t('routing.col.successRate')}</th>
                      <th>{t('routing.col.counts')}</th>
                      <th>{t('routing.col.actions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.servers.map((srv) => {
                      const pr = probeResults[srv.id];
                      return (
                        <tr key={srv.id}>
                          <td>
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                              <span className={`status-dot ${srv.healthy ? '' : 'offline'}`} />
                              {srv.healthy ? t('routing.healthy') : t('routing.unhealthy')}
                            </span>
                          </td>
                          <td><span className="badge badge-local mono">{srv.protocol}</span></td>
                          <td className="mono">
                            <div>{srv.raw}</div>
                            {pr && (
                              <div style={{ fontSize: 11, color: pr.ok ? 'var(--success)' : 'var(--danger)' }}>
                                {pr.ok
                                  ? t('routing.probeOk', {
                                      latency: pr.latency_ms.toFixed(1),
                                      rcode: pr.rcode ?? 'OK',
                                    })
                                  : t('routing.probeFail', { error: pr.error ?? '' })}
                              </div>
                            )}
                            {!pr && srv.last_error && (
                              <div style={{ fontSize: 11, color: 'var(--danger)' }}>{srv.last_error}</div>
                            )}
                          </td>
                          <td className="mono tabular">{srv.ewma_latency_ms > 0 ? `${srv.ewma_latency_ms.toFixed(1)}ms` : '-'}</td>
                          <td className="mono tabular">{srv.success_rate.toFixed(1)}%</td>
                          <td className="mono tabular">{srv.queries} / {srv.failures}</td>
                          <td>
                            <button
                              className="btn btn-sm"
                              disabled={probingId === srv.id}
                              onClick={() => probe(srv.id)}
                            >
                              {probingId === srv.id ? t('routing.probing') : t('routing.probe')}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Rules & GeoSite Summary */}
      {rules && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Globe size={15} color="var(--info)" /> {t('routing.geosite.title')}
              </h3>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
              {rules.geosite_categories.length === 0 ? (
                <span className="card-sub">{t('routing.geosite.empty')}</span>
              ) : (
                rules.geosite_categories.map((cat) => (
                  <span key={cat.tag} className="badge badge-neutral mono">
                    geosite:{cat.tag} ({cat.rule_count})
                  </span>
                ))
              )}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t('routing.geosite.colTag')}</th>
                    <th>{t('routing.geosite.colAction')}</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.geosite_route_rules.length === 0 ? (
                    <tr>
                      <td colSpan={2} className="card-sub">{t('routing.geosite.noRules')}</td>
                    </tr>
                  ) : (
                    rules.geosite_route_rules.map((r, i) => (
                      <tr key={i}>
                        <td className="mono">geosite:{r.tag}</td>
                        <td className="mono">
                          {r.action.type === 'group' ? `@${String(r.action.value)}` : r.action.type}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <ShieldCheck size={15} color="var(--success)" /> {t('routing.local.title')}
              </h3>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, fontSize: 13 }}>
              <div className="kpi-card" style={{ padding: 12 }}>
                <div className="kpi-top"><span>{t('routing.local.hosts')}</span></div>
                <div className="kpi-value" style={{ fontSize: 22 }}>{rules.hosts_count}</div>
              </div>
              <div className="kpi-card" style={{ padding: 12 }}>
                <div className="kpi-top"><span>{t('routing.local.blocklist')}</span></div>
                <div className="kpi-value" style={{ fontSize: 22 }}>
                  {rules.blocklist_blocked_count} / {rules.blocklist_allowed_count}
                </div>
              </div>
              <div className="kpi-card" style={{ padding: 12 }}>
                <div className="kpi-top"><span>{t('routing.local.address')}</span></div>
                <div className="kpi-value" style={{ fontSize: 22 }}>{rules.address_rules_count}</div>
              </div>
              <div className="kpi-card" style={{ padding: 12 }}>
                <div className="kpi-top"><span>{t('routing.local.domainServer')}</span></div>
                <div className="kpi-value" style={{ fontSize: 22 }}>{rules.domain_server_rules_count}</div>
              </div>
            </div>
            {(rules.local_domains ?? []).length > 0 && (
              <div style={{ marginTop: 12, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
                <div className="card-sub" style={{ marginBottom: 8 }}>{t('routing.local.localDomains')}</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {(rules.local_domains ?? []).map((dom) => (
                    <span key={dom} className="badge badge-fresh mono">
                      local=/{dom}/
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
};
