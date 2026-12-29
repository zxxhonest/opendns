import React, { useCallback, useEffect, useState } from 'react';
import {
  Globe,
  Network,
  Pencil,
  Pin,
  Plus,
  Radio,
  Save,
  Send,
  Server,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatDuration } from '../api';
import type {
  DhcpLeaseView,
  DhcpSettingsPayload,
  DhcpStaticHostView,
  DhcpStatus,
  DhcpV6PrefixView,
  RaAnnounceResponse,
} from '../api';
import { useI18n } from '../i18n';

interface Props {
  refreshTick: number;
}

type SubTab = 'devices' | 'static' | 'settings';
type LeaseFilter = 'all' | 'v4' | 'v6' | 'static' | 'dynamic';

function buildPayloadFromStatus(
  s: DhcpStatus,
  overrides?: Partial<DhcpSettingsPayload>,
): DhcpSettingsPayload {
  return {
    v4_enabled: s.v4_switch_on,
    v6_enabled: s.v6_switch_on,
    enable_ra: s.ra_enabled,
    domain: s.domain,
    authoritative: s.authoritative,
    interface: s.interface,
    server_ip: s.server_ip,
    mtu: s.mtu,
    routers: s.routers,
    dns_v4: s.dns_v4,
    dns_v6: s.dns_v6,
    domain_search_v6: s.domain_search_v6,
    ra_interval_secs: s.ra_interval_secs,
    ra_router_lifetime_secs: s.ra_router_lifetime_secs,
    ra_preference: s.ra_preference,
    v4_pools: s.v4_pools.map((p) => ({
      start: p.start,
      end: p.end,
      netmask: p.netmask,
      lease_secs: p.lease_secs,
    })),
    v6_prefixes: s.v6_prefixes.map((p) => ({
      start: p.start,
      end: p.end,
      prefix_len: p.prefix_len,
      mode: p.mode,
      ra_names: p.ra_names,
      lease_secs: p.lease_secs,
      constructor: p.constructor ?? null,
    })),
    ...overrides,
  };
}

function splitCsv(s: string): string[] {
  return s
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
}

export const DhcpPreview: React.FC<Props> = ({ refreshTick }) => {
  const { t } = useI18n();
  const [status, setStatus] = useState<DhcpStatus | null>(null);
  const [subTab, setSubTab] = useState<SubTab>('devices');
  const [leaseFilter, setLeaseFilter] = useState<LeaseFilter>('all');
  const [search, setSearch] = useState('');
  const [notice, setNotice] = useState<{ kind: 'success' | 'info' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  // Static host form state
  const [editIdx, setEditIdx] = useState<number | null>(null);
  const [shMac, setShMac] = useState('');
  const [shDuid, setShDuid] = useState('');
  const [shHost, setShHost] = useState('');
  const [shV4, setShV4] = useState('');
  const [shV6, setShV6] = useState('');
  const [shLease, setShLease] = useState('');

  // Settings form state (initialized once on first load & synced after save)
  const [formInit, setFormInit] = useState(false);
  const [fV4On, setFV4On] = useState(false);
  const [fV6On, setFV6On] = useState(false);
  const [fRaOn, setFRaOn] = useState(false);
  const [fDomain, setFDomain] = useState('lan');
  const [fAuth, setFAuth] = useState(false);
  const [fIface, setFIface] = useState('');
  const [fServerIp, setFServerIp] = useState('');
  const [fMtu, setFMtu] = useState('');
  const [fRouters, setFRouters] = useState('');
  const [fDnsV4, setFDnsV4] = useState('');
  const [fDnsV6, setFDnsV6] = useState('');
  const [fSearchV6, setFSearchV6] = useState('');
  const [fRaInterval, setFRaInterval] = useState('600');
  const [fRaLifetime, setFRaLifetime] = useState('1800');
  const [fRaPref, setFRaPref] = useState<'high' | 'medium' | 'low'>('medium');
  const [fV4Pools, setFV4Pools] = useState<
    { start: string; end: string; netmask: string; lease_secs: string }[]
  >([]);
  const [fV6Prefixes, setFV6Prefixes] = useState<
    {
      start: string;
      end: string;
      prefix_len: string;
      mode: DhcpV6PrefixView['mode'];
      ra_names: boolean;
      lease_secs: string;
      constructor: string;
    }[]
  >([]);

  const syncFormFromStatus = useCallback((s: DhcpStatus) => {
    setFV4On(s.v4_switch_on);
    setFV6On(s.v6_switch_on);
    setFRaOn(s.ra_enabled);
    setFDomain(s.domain ?? '');
    setFAuth(s.authoritative);
    setFIface(s.interface ?? '');
    setFServerIp(s.server_ip ?? '');
    setFMtu(s.mtu ? String(s.mtu) : '');
    setFRouters(s.routers.join(', '));
    setFDnsV4(s.dns_v4.join(', '));
    setFDnsV6(s.dns_v6.join(', '));
    setFSearchV6(s.domain_search_v6.join(', '));
    setFRaInterval(String(s.ra_interval_secs));
    setFRaLifetime(String(s.ra_router_lifetime_secs));
    setFRaPref(s.ra_preference);
    setFV4Pools(
      s.v4_pools.map((p) => ({
        start: p.start,
        end: p.end,
        netmask: p.netmask,
        lease_secs: String(p.lease_secs),
      })),
    );
    setFV6Prefixes(
      s.v6_prefixes.map((p) => ({
        start: p.start,
        end: p.end ?? '',
        prefix_len: String(p.prefix_len),
        mode: p.mode,
        ra_names: p.ra_names,
        lease_secs: String(p.lease_secs),
        constructor: p.constructor ?? '',
      })),
    );
  }, []);

  const load = useCallback(() => {
    apiFetch<DhcpStatus>('/api/dhcp/status')
      .then((res) => {
        setStatus(res);
        if (!formInit) {
          syncFormFromStatus(res);
          setFormInit(true);
        }
      })
      .catch((e: Error) => setNotice({ kind: 'error', text: e.message }));
  }, [formInit, syncFormFromStatus]);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  const renderStateBadge = (raw: string) => {
    if (raw.startsWith('active')) {
      return <span className="badge badge-fresh">{t('dhcp.state.active')}</span>;
    }
    if (raw.startsWith('standby')) {
      return <span className="badge badge-stale">{t('dhcp.state.standby')}</span>;
    }
    if (raw.startsWith('error')) {
      return <span className="badge badge-error">{t('dhcp.state.error')}</span>;
    }
    return <span className="badge badge-neutral">{t('dhcp.state.disabled')}</span>;
  };

  const applySettings = async (payload: DhcpSettingsPayload, successText: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ ok: boolean; status: DhcpStatus }>('/api/dhcp/settings', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      setStatus(res.status);
      syncFormFromStatus(res.status);
      setNotice({ kind: 'success', text: successText });
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const toggleSwitch = async (kind: 'v4' | 'v6' | 'ra' | 'auth') => {
    if (!status || busy) return;
    if (kind === 'v4') {
      const next = !status.v4_switch_on;
      const pools =
        next && status.v4_pools.length === 0
          ? [{ start: '192.168.1.100', end: '192.168.1.200', netmask: '255.255.255.0', lease_secs: 43200 }]
          : status.v4_pools.map((p) => ({
              start: p.start,
              end: p.end,
              netmask: p.netmask,
              lease_secs: p.lease_secs,
            }));
      await applySettings(
        buildPayloadFromStatus(status, { v4_enabled: next, enable_ra: status.ra_enabled, v4_pools: pools }),
        t('dhcp.settings.toggleOk'),
      );
    } else if (kind === 'v6') {
      const next = !status.v6_switch_on;
      const prefixes =
        next && status.v6_prefixes.length === 0
          ? [
              {
                start: 'fd00:1::',
                end: null,
                prefix_len: 64,
                mode: 'slaac' as const,
                ra_names: true,
                lease_secs: 43200,
                constructor: null,
              },
            ]
          : status.v6_prefixes.map((p) => ({
              start: p.start,
              end: p.end,
              prefix_len: p.prefix_len,
              mode: p.mode,
              ra_names: p.ra_names,
              lease_secs: p.lease_secs,
              constructor: p.constructor ?? null,
            }));
      await applySettings(
        buildPayloadFromStatus(status, { v6_enabled: next, enable_ra: status.ra_enabled, v6_prefixes: prefixes }),
        t('dhcp.settings.toggleOk'),
      );
    } else if (kind === 'auth') {
      const next = !status.authoritative;
      await applySettings(
        buildPayloadFromStatus(status, { authoritative: next }),
        next ? t('dhcp.settings.authOnOk') : t('dhcp.settings.authOffOk'),
      );
    } else {
      const next = !status.ra_enabled;
      const prefixes =
        next && status.v6_prefixes.length === 0
          ? [
              {
                start: 'fd00:1::',
                end: null,
                prefix_len: 64,
                mode: 'slaac' as const,
                ra_names: true,
                lease_secs: 43200,
                constructor: null,
              },
            ]
          : status.v6_prefixes.map((p) => ({
              start: p.start,
              end: p.end,
              prefix_len: p.prefix_len,
              mode: p.mode,
              ra_names: p.ra_names,
              lease_secs: p.lease_secs,
              constructor: p.constructor ?? null,
            }));
      await applySettings(
        buildPayloadFromStatus(status, {
          enable_ra: next,
          v6_enabled: next ? true : status.v6_switch_on,
          v6_prefixes: prefixes,
        }),
        t('dhcp.settings.toggleOk'),
      );
    }
  };

  const saveSettingsForm = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload: DhcpSettingsPayload = {
      v4_enabled: fV4On,
      v6_enabled: fV6On,
      enable_ra: fRaOn,
      domain: fDomain.trim() || null,
      authoritative: fAuth,
      interface: fIface.trim() || null,
      server_ip: fServerIp.trim() || null,
      mtu: fMtu.trim() ? Number(fMtu) : null,
      routers: splitCsv(fRouters),
      dns_v4: splitCsv(fDnsV4),
      dns_v6: splitCsv(fDnsV6),
      domain_search_v6: splitCsv(fSearchV6),
      ra_interval_secs: Math.max(4, Number(fRaInterval) || 600),
      ra_router_lifetime_secs: Math.min(9000, Number(fRaLifetime) || 1800),
      ra_preference: fRaPref,
      v4_pools: fV4Pools.map((p) => ({
        start: p.start.trim(),
        end: p.end.trim(),
        netmask: p.netmask.trim() || null,
        lease_secs: Math.max(60, Number(p.lease_secs) || 43200),
      })),
      v6_prefixes: fV6Prefixes.map((p) => ({
        start: p.start.trim(),
        end: p.end.trim() || null,
        prefix_len: Math.min(128, Math.max(1, Number(p.prefix_len) || 64)),
        mode: p.mode,
        ra_names: p.ra_names,
        lease_secs: Math.max(60, Number(p.lease_secs) || 43200),
        constructor: p.constructor.trim() || null,
      })),
    };
    await applySettings(payload, t('dhcp.settings.savedOk'));
  };

  const announceRa = async () => {
    setBusy(true);
    try {
      const res = await apiFetch<RaAnnounceResponse>('/api/dhcp/ra/announce', { method: 'POST' });
      if (res.triggered) {
        setNotice({
          kind: 'success',
          text: t('dhcp.announceOk', { bytes: res.packet_bytes, prefixes: res.prefixes }),
        });
      } else {
        setNotice({
          kind: 'info',
          text: t('dhcp.announceStandby', {
            status: res.ra_status,
            bytes: res.packet_bytes,
            m: res.flag_m ? 1 : 0,
            o: res.flag_o ? 1 : 0,
          }),
        });
      }
      load();
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const revokeLease = async (ip: string) => {
    try {
      await apiFetch(`/api/dhcp/lease?ip=${encodeURIComponent(ip)}`, { method: 'DELETE' });
      setNotice({ kind: 'success', text: t('dhcp.leases.revoked', { ip }) });
      load();
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    }
  };

  const pinLease = async (lease: DhcpLeaseView) => {
    setBusy(true);
    try {
      const isMac = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(lease.identifier);
      const res = await apiFetch<{ ok: boolean; status: DhcpStatus }>('/api/dhcp/static-host', {
        method: 'POST',
        body: JSON.stringify({
          mac: isMac ? lease.identifier : null,
          duid: !isMac ? lease.identifier : null,
          hostname: lease.hostname,
          ipv4: lease.family === 'v4' ? lease.ip : null,
          ipv6: lease.family === 'v6' ? lease.ip : null,
          lease_secs: null,
        }),
      });
      setStatus(res.status);
      setNotice({
        kind: 'success',
        text: t('dhcp.leases.pinnedOk', { ip: lease.ip, id: lease.identifier }),
      });
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const resetStaticForm = () => {
    setEditIdx(null);
    setShMac('');
    setShDuid('');
    setShHost('');
    setShV4('');
    setShV6('');
    setShLease('');
  };

  const beginEditStatic = (h: DhcpStaticHostView, idx: number) => {
    setEditIdx(idx);
    setShMac(h.mac ?? '');
    setShDuid(h.duid ?? '');
    setShHost(h.hostname ?? '');
    setShV4(h.ipv4 ?? '');
    setShV6(h.ipv6 ?? '');
    setShLease(h.lease_secs ? String(h.lease_secs) : '');
  };

  const submitStaticHost = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ ok: boolean; status: DhcpStatus }>('/api/dhcp/static-host', {
        method: 'POST',
        body: JSON.stringify({
          mac: shMac.trim() || null,
          duid: shDuid.trim() || null,
          hostname: shHost.trim() || null,
          ipv4: shV4.trim() || null,
          ipv6: shV6.trim() || null,
          lease_secs: shLease.trim() ? Number(shLease) : null,
          edit_index: editIdx,
        }),
      });
      setStatus(res.status);
      resetStaticForm();
      setNotice({ kind: 'success', text: t('dhcp.static.savedOk') });
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const deleteStaticHost = async (idx: number) => {
    setBusy(true);
    try {
      const res = await apiFetch<{ ok: boolean; status: DhcpStatus }>(
        `/api/dhcp/static-host?index=${idx}`,
        { method: 'DELETE' },
      );
      setStatus(res.status);
      if (editIdx === idx) resetStaticForm();
      setNotice({ kind: 'success', text: t('dhcp.static.deletedOk') });
    } catch (e) {
      setNotice({ kind: 'error', text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  if (!status) {
    return <div className="card card-sub">{t('dhcp.loading')}</div>;
  }

  const v4LeaseCount = status.leases.filter((l) => l.family === 'v4').length;
  const v6LeaseCount = status.leases.filter((l) => l.family === 'v6').length;
  const query = search.trim().toLowerCase();
  const filteredLeases = status.leases.filter((l) => {
    if (leaseFilter === 'v4' && l.family !== 'v4') return false;
    if (leaseFilter === 'v6' && l.family !== 'v6') return false;
    if (leaseFilter === 'static' && !l.is_static) return false;
    if (leaseFilter === 'dynamic' && l.is_static) return false;
    if (!query) return true;
    return (
      l.ip.toLowerCase().includes(query) ||
      l.identifier.toLowerCase().includes(query) ||
      (l.hostname ?? '').toLowerCase().includes(query)
    );
  });

  return (
    <>
      {/* Top 4 Service Switch & Status KPI Cards */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-top">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Server size={15} color="var(--primary)" /> {t('dhcp.kpi.v4')}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={status.v4_switch_on}
              disabled={busy}
              className={`flat-switch ${status.v4_switch_on ? 'on' : ''}`}
              onClick={() => toggleSwitch('v4')}
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <div className="kpi-value">{v4LeaseCount}</div>
            {renderStateBadge(status.v4_status)}
          </div>
          <div className="kpi-meta tabular" style={{ flexWrap: 'wrap' }}>
            <span>{t('dhcp.kpi.v4Meta', { acks: status.stats.v4_acks, discovers: status.stats.v4_discovers })}</span>
            <span
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
              title={t('dhcp.settings.authoritativeDesc')}
            >
              <span>{t('dhcp.kpi.authoritative')}</span>
              <button
                type="button"
                role="switch"
                aria-checked={status.authoritative}
                aria-label={t('dhcp.settings.authoritative')}
                disabled={busy}
                className={`flat-switch flat-switch-sm ${status.authoritative ? 'on' : ''}`}
                onClick={() => toggleSwitch('auth')}
              />
            </span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Globe size={15} color="var(--info)" /> {t('dhcp.kpi.v6')}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={status.v6_switch_on}
              disabled={busy}
              className={`flat-switch ${status.v6_switch_on ? 'on' : ''}`}
              onClick={() => toggleSwitch('v6')}
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <div className="kpi-value">{v6LeaseCount}</div>
            {renderStateBadge(status.v6_status)}
          </div>
          <div className="kpi-meta tabular">
            <span>{t('dhcp.kpi.v6Meta', { replies: status.stats.v6_replies, info: status.stats.v6_info_replies })}</span>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Radio size={15} color="var(--success)" /> {t('dhcp.kpi.ra')}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={status.ra_enabled}
              disabled={busy}
              className={`flat-switch ${status.ra_enabled ? 'on' : ''}`}
              onClick={() => toggleSwitch('ra')}
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <div className="kpi-value">{status.stats.ra_sent}</div>
            {renderStateBadge(status.ra_status)}
          </div>
          <div className="kpi-meta tabular">
            <span>{t('dhcp.kpi.raMeta', { sent: status.stats.ra_sent, rs: status.stats.rs_received })}</span>
            <button
              type="button"
              className="btn btn-sm"
              style={{ padding: '2px 7px', fontSize: 11 }}
              disabled={busy || !status.ra_enabled}
              onClick={announceRa}
            >
              <Send size={11} /> {t('dhcp.announceRa')}
            </button>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Network size={15} color="var(--purple)" /> {t('dhcp.kpi.bindings')}
            </span>
          </div>
          <div className="kpi-value">{status.static_hosts.length}</div>
          <div className="kpi-meta mono">
            <span>{status.domain ? t('dhcp.kpi.domain', { domain: status.domain }) : '-'}</span>
            <span>{t('dhcp.settings.v4PortsNote', { v4Port: status.v4_port, v6Port: status.v6_port })}</span>
          </div>
        </div>
      </div>

      {notice && (
        <div
          className={`alert ${
            notice.kind === 'success'
              ? 'alert-success'
              : notice.kind === 'info'
                ? 'alert-info'
                : 'alert-error'
          }`}
        >
          {notice.text}
        </div>
      )}

      {/* Sub-navigation bar */}
      <div className="segmented segmented-muted" style={{ alignSelf: 'flex-start' }}>
        <button
          type="button"
          className={`segmented-btn ${subTab === 'devices' ? 'active' : ''}`}
          onClick={() => setSubTab('devices')}
        >
          {t('dhcp.tab.devices')} ({status.leases.length})
        </button>
        <button
          type="button"
          className={`segmented-btn ${subTab === 'static' ? 'active' : ''}`}
          onClick={() => setSubTab('static')}
        >
          {t('dhcp.tab.static')} ({status.static_hosts.length})
        </button>
        <button
          type="button"
          className={`segmented-btn ${subTab === 'settings' ? 'active' : ''}`}
          onClick={() => {
            syncFormFromStatus(status);
            setSubTab('settings');
          }}
        >
          {t('dhcp.tab.settings')}
        </button>
      </div>

      {/* Sub-Tab 1: Devices & Active Leases */}
      {subTab === 'devices' && (
        <div className="card">
          <div className="card-header" style={{ flexWrap: 'wrap' }}>
            <h2 className="card-title">{t('dhcp.leases.title')}</h2>
            <div className="toolbar">
              <input
                className="input"
                placeholder={t('dhcp.leases.search')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                style={{ width: 220 }}
              />
              <div className="filter-pills">
                {(
                  [
                    ['all', t('dhcp.leases.filterAll')],
                    ['v4', 'IPv4'],
                    ['v6', 'IPv6'],
                    ['static', t('dhcp.leases.filterStatic')],
                    ['dynamic', t('dhcp.leases.filterDynamic')],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    className={`pill ${leaseFilter === k ? 'active' : ''}`}
                    onClick={() => setLeaseFilter(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('dhcp.leases.colFamily')}</th>
                  <th>{t('dhcp.leases.colIp')}</th>
                  <th>{t('dhcp.leases.colId')}</th>
                  <th>{t('dhcp.leases.colHost')}</th>
                  <th>{t('dhcp.leases.colRemain')}</th>
                  <th>{t('dhcp.leases.colType')}</th>
                  <th>{t('dhcp.leases.colActions')}</th>
                </tr>
              </thead>
              <tbody>
                {filteredLeases.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                      {t('dhcp.leases.empty')}
                    </td>
                  </tr>
                ) : (
                  filteredLeases.map((l) => (
                    <tr key={l.ip}>
                      <td>
                        <span className={`badge ${l.family === 'v4' ? 'badge-local' : 'badge-upstream'} mono`}>
                          {l.family === 'v4' ? 'IPv4' : 'IPv6'}
                        </span>
                      </td>
                      <td className="mono">{l.ip}</td>
                      <td className="mono cell-ellipsis" style={{ maxWidth: 200 }} title={l.identifier}>
                        {l.identifier}
                      </td>
                      <td className="mono">
                        {l.hostname
                          ? status.domain && !l.hostname.includes('.')
                            ? `${l.hostname}.${status.domain}`
                            : l.hostname
                          : '-'}
                      </td>
                      <td className="mono tabular">
                        {l.remaining_secs < 0 ? t('dhcp.leases.infinite') : formatDuration(l.remaining_secs)}
                      </td>
                      <td>
                        <span className={`badge ${l.is_static ? 'badge-fresh' : 'badge-neutral'}`}>
                          {l.is_static ? t('dhcp.leases.static') : t('dhcp.leases.dynamic')}
                        </span>
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          {!l.is_static && (
                            <button
                              className="btn btn-sm"
                              disabled={busy}
                              onClick={() => pinLease(l)}
                              title={t('dhcp.leases.pinIp')}
                            >
                              <Pin size={12} /> {t('dhcp.leases.pinIp')}
                            </button>
                          )}
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={busy}
                            onClick={() => revokeLease(l.ip)}
                            title={t('dhcp.leases.revoke')}
                          >
                            <Trash2 size={12} /> {t('dhcp.leases.revoke')}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Sub-Tab 2: Static IP Bindings */}
      {subTab === 'static' && (
        <>
          <form className="card" onSubmit={submitStaticHost}>
            <div className="card-header">
              <h2 className="card-title">
                {editIdx !== null ? t('dhcp.static.editTitle') : t('dhcp.static.addTitle')}
              </h2>
            </div>
            <div className="form-grid">
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldMac')}</span>
                <input
                  className="input mono"
                  placeholder="aa:bb:cc:dd:ee:ff"
                  value={shMac}
                  onChange={(e) => setShMac(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldHost')}</span>
                <input
                  className="input mono"
                  placeholder="nas"
                  value={shHost}
                  onChange={(e) => setShHost(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldV4')}</span>
                <input
                  className="input mono"
                  placeholder="192.168.1.10"
                  value={shV4}
                  onChange={(e) => setShV4(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldV6')}</span>
                <input
                  className="input mono"
                  placeholder="fd00:1::10"
                  value={shV6}
                  onChange={(e) => setShV6(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldDuid')}</span>
                <input
                  className="input mono"
                  placeholder="00:01:00:01:..."
                  value={shDuid}
                  onChange={(e) => setShDuid(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.static.fieldLease')}</span>
                <input
                  className="input mono"
                  placeholder="43200"
                  value={shLease}
                  onChange={(e) => setShLease(e.target.value)}
                />
              </label>
            </div>
            <div className="toolbar" style={{ marginTop: 12 }}>
              <button className="btn btn-primary btn-sm" type="submit" disabled={busy}>
                {editIdx !== null ? <Save size={14} /> : <Plus size={14} />}
                {editIdx !== null ? t('dhcp.static.saveBtn') : t('dhcp.static.addBtn')}
              </button>
              {editIdx !== null && (
                <button className="btn btn-sm" type="button" onClick={resetStaticForm}>
                  {t('dhcp.static.cancelBtn')}
                </button>
              )}
            </div>
          </form>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">{t('dhcp.static.title')}</h3>
            </div>
            {status.static_hosts.length === 0 ? (
              <div className="card-sub">{t('dhcp.static.empty')}</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t('dhcp.static.colMac')}</th>
                      <th>{t('dhcp.static.colDuid')}</th>
                      <th>{t('dhcp.static.colHost')}</th>
                      <th>{t('dhcp.static.colV4')}</th>
                      <th>{t('dhcp.static.colV6')}</th>
                      <th>{t('dhcp.static.colLease')}</th>
                      <th>{t('dhcp.static.colActions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.static_hosts.map((h, i) => (
                      <tr key={i}>
                        <td className="mono">{h.mac ?? '-'}</td>
                        <td className="mono cell-ellipsis" style={{ maxWidth: 160 }} title={h.duid ?? ''}>
                          {h.duid ?? '-'}
                        </td>
                        <td className="mono">{h.hostname ?? '-'}</td>
                        <td className="mono">{h.ipv4 ?? '-'}</td>
                        <td className="mono">{h.ipv6 ?? '-'}</td>
                        <td className="mono tabular">
                          {h.lease_secs ? formatDuration(h.lease_secs) : '-'}
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'inline-flex', gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => beginEditStatic(h, i)}
                            >
                              <Pencil size={12} /> {t('dhcp.static.editBtn')}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={busy}
                              onClick={() => deleteStaticHost(i)}
                            >
                              <Trash2 size={12} /> {t('dhcp.static.deleteBtn')}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* Sub-Tab 3: IP Pools, IPv6 RA/SLAAC & Network Settings */}
      {subTab === 'settings' && (
        <form onSubmit={saveSettingsForm} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* IPv4 Pools */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-title">{t('dhcp.pools.title')}</h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  setFV4Pools((prev) => [
                    ...prev,
                    {
                      start: '192.168.1.100',
                      end: '192.168.1.200',
                      netmask: '255.255.255.0',
                      lease_secs: '43200',
                    },
                  ])
                }
              >
                <Plus size={14} /> {t('dhcp.settings.addPool')}
              </button>
            </div>
            {fV4Pools.length === 0 ? (
              <div className="card-sub">{t('dhcp.pools.empty')}</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {fV4Pools.map((p, i) => (
                  <div key={i} className="pool-editor-row">
                    <label className="field">
                      <span className="field-label">{t('dhcp.settings.startIp')}</span>
                      <input
                        className="input mono"
                        value={p.start}
                        onChange={(e) =>
                          setFV4Pools((prev) =>
                            prev.map((row, idx) => (idx === i ? { ...row, start: e.target.value } : row)),
                          )
                        }
                      />
                    </label>
                    <label className="field">
                      <span className="field-label">{t('dhcp.settings.endIp')}</span>
                      <input
                        className="input mono"
                        value={p.end}
                        onChange={(e) =>
                          setFV4Pools((prev) =>
                            prev.map((row, idx) => (idx === i ? { ...row, end: e.target.value } : row)),
                          )
                        }
                      />
                    </label>
                    <label className="field">
                      <span className="field-label">{t('dhcp.settings.netmask')}</span>
                      <input
                        className="input mono"
                        value={p.netmask}
                        onChange={(e) =>
                          setFV4Pools((prev) =>
                            prev.map((row, idx) => (idx === i ? { ...row, netmask: e.target.value } : row)),
                          )
                        }
                      />
                    </label>
                    <label className="field">
                      <span className="field-label">{t('dhcp.settings.leaseSecs')}</span>
                      <input
                        className="input mono"
                        value={p.lease_secs}
                        onChange={(e) =>
                          setFV4Pools((prev) =>
                            prev.map((row, idx) => (idx === i ? { ...row, lease_secs: e.target.value } : row)),
                          )
                        }
                      />
                    </label>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => setFV4Pools((prev) => prev.filter((_, idx) => idx !== i))}
                    >
                      <Trash2 size={13} /> {t('dhcp.settings.remove')}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Basic Network Options */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-title">{t('dhcp.settings.networkTitle')}</h2>
            </div>
            <div className="form-grid">
              <label className="field">
                <span className="field-label">{t('dhcp.settings.router')}</span>
                <input
                  className="input mono"
                  placeholder="192.168.1.1"
                  value={fRouters}
                  onChange={(e) => setFRouters(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.dnsV4')}</span>
                <input
                  className="input mono"
                  placeholder="192.168.1.1"
                  value={fDnsV4}
                  onChange={(e) => setFDnsV4(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.domain')}</span>
                <input
                  className="input mono"
                  placeholder="lan"
                  value={fDomain}
                  onChange={(e) => setFDomain(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.serverIp')}</span>
                <input
                  className="input mono"
                  placeholder="192.168.1.1"
                  value={fServerIp}
                  onChange={(e) => setFServerIp(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.iface')}</span>
                <input
                  className="input mono"
                  placeholder="eth0"
                  value={fIface}
                  onChange={(e) => setFIface(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.mtu')}</span>
                <input
                  className="input mono"
                  placeholder="1500"
                  value={fMtu}
                  onChange={(e) => setFMtu(e.target.value)}
                />
              </label>
            </div>
            <div className="switch-row" style={{ marginTop: 12 }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--text)' }}>
                  {t('dhcp.settings.authoritative')}
                </span>
                <span className="card-sub">{t('dhcp.settings.authoritativeDesc')}</span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={fAuth}
                aria-label={t('dhcp.settings.authoritative')}
                disabled={busy}
                className={`flat-switch ${fAuth ? 'on' : ''}`}
                onClick={() => setFAuth((v) => !v)}
              />
            </div>
          </div>

          {/* IPv6 Prefixes & RA Parameters */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-title">{t('dhcp.prefixes.title')}</h2>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  setFV6Prefixes((prev) => [
                    ...prev,
                    {
                      start: 'fd00:1::',
                      end: '',
                      prefix_len: '64',
                      mode: 'slaac',
                      ra_names: true,
                      lease_secs: '43200',
                      constructor: '',
                    },
                  ])
                }
              >
                <Plus size={14} /> {t('dhcp.settings.addPrefix')}
              </button>
            </div>

            {fV6Prefixes.length === 0 ? (
              <div className="card-sub" style={{ marginBottom: 12 }}>{t('dhcp.prefixes.empty')}</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 14 }}>
                {fV6Prefixes.map((p, i) => (
                  <div key={i} className="v6-editor-row">
                    <div className="form-grid">
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.prefixStart')}</span>
                        <input
                          className="input mono"
                          value={p.start}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) => (idx === i ? { ...row, start: e.target.value } : row)),
                            )
                          }
                        />
                      </label>
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.prefixEnd')}</span>
                        <input
                          className="input mono"
                          placeholder="fd00:1::1ff"
                          value={p.end}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) => (idx === i ? { ...row, end: e.target.value } : row)),
                            )
                          }
                        />
                      </label>
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.constructor')}</span>
                        <input
                          className="input mono"
                          placeholder="homelan"
                          value={p.constructor}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) =>
                                idx === i ? { ...row, constructor: e.target.value } : row,
                              ),
                            )
                          }
                        />
                      </label>
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.prefixLen')}</span>
                        <input
                          className="input mono"
                          value={p.prefix_len}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) =>
                                idx === i ? { ...row, prefix_len: e.target.value } : row,
                              ),
                            )
                          }
                        />
                      </label>
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.mode')}</span>
                        <select
                          className="select"
                          value={p.mode}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) =>
                                idx === i
                                  ? { ...row, mode: e.target.value as DhcpV6PrefixView['mode'] }
                                  : row,
                              ),
                            )
                          }
                        >
                          <option value="slaac">SLAAC</option>
                          <option value="ra_only">RA-Only</option>
                          <option value="ra_stateless">RA-Stateless</option>
                          <option value="stateful">Stateful</option>
                          <option value="slaac_stateful">SLAAC + Stateful</option>
                        </select>
                      </label>
                      <label className="field">
                        <span className="field-label">{t('dhcp.settings.leaseSecs')}</span>
                        <input
                          className="input mono"
                          value={p.lease_secs}
                          onChange={(e) =>
                            setFV6Prefixes((prev) =>
                              prev.map((row, idx) =>
                                idx === i ? { ...row, lease_secs: e.target.value } : row,
                              ),
                            )
                          }
                        />
                      </label>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                      <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                          <input
                            type="checkbox"
                            checked={p.ra_names}
                            onChange={(e) =>
                              setFV6Prefixes((prev) =>
                                prev.map((row, idx) =>
                                  idx === i ? { ...row, ra_names: e.target.checked } : row,
                                ),
                              )
                            }
                          />
                          ra-names (EUI-64 DNS)
                        </label>
                        {p.constructor.trim() && (() => {
                          const live = status.v6_prefixes[i]?.resolved_prefixes ?? [];
                          return live.length > 0 ? (
                            <span className="badge badge-fresh mono" style={{ fontSize: 11 }}>
                              {t('dhcp.settings.resolvedPrefixes')}: {live.join(', ')}
                            </span>
                          ) : (
                            <span className="badge badge-stale" style={{ fontSize: 11 }}>
                              {t('dhcp.settings.waitingPrefix')}
                            </span>
                          );
                        })()}
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => setFV6Prefixes((prev) => prev.filter((_, idx) => idx !== i))}
                      >
                        <Trash2 size={13} /> {t('dhcp.settings.remove')}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="form-grid" style={{ paddingTop: 10, borderTop: '1px solid var(--border)' }}>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.dnsV6')}</span>
                <input
                  className="input mono"
                  placeholder="fd00:1::1"
                  value={fDnsV6}
                  onChange={(e) => setFDnsV6(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.searchV6')}</span>
                <input
                  className="input mono"
                  placeholder="lan"
                  value={fSearchV6}
                  onChange={(e) => setFSearchV6(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.raPref')}</span>
                <select
                  className="select"
                  value={fRaPref}
                  onChange={(e) => setFRaPref(e.target.value as 'high' | 'medium' | 'low')}
                >
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.raInterval')}</span>
                <input
                  className="input mono"
                  value={fRaInterval}
                  onChange={(e) => setFRaInterval(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t('dhcp.settings.raLifetime')}</span>
                <input
                  className="input mono"
                  value={fRaLifetime}
                  onChange={(e) => setFRaLifetime(e.target.value)}
                />
              </label>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button className="btn btn-primary" type="submit" disabled={busy}>
              <Save size={15} /> {busy ? t('dhcp.settings.saving') : t('dhcp.settings.saveApply')}
            </button>
          </div>
        </form>
      )}
    </>
  );
};
