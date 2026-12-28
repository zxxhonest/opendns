import React, { useEffect, useState } from 'react';
import { Clock, Network } from 'lucide-react';
import { apiFetch } from '../api';
import type { DhcpStatus } from '../api';
import { useI18n } from '../i18n';
import type { MessageKey } from '../i18n/zh';

const FEATURES: [MessageKey, MessageKey][] = [
  ['dhcp.feat1.title', 'dhcp.feat1.desc'],
  ['dhcp.feat2.title', 'dhcp.feat2.desc'],
  ['dhcp.feat3.title', 'dhcp.feat3.desc'],
  ['dhcp.feat4.title', 'dhcp.feat4.desc'],
];

export const DhcpPreview: React.FC = () => {
  const { t } = useI18n();
  const [status, setStatus] = useState<DhcpStatus | null>(null);

  useEffect(() => {
    apiFetch<DhcpStatus>('/api/dhcp/status')
      .then(setStatus)
      .catch(() => {});
  }, []);

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Network size={16} color="var(--primary)" /> {t('dhcp.title')}
            </h2>
            <div className="card-sub">{t('dhcp.sub')}</div>
          </div>
          <span className="badge badge-stale">
            <Clock size={12} style={{ marginRight: 4 }} /> {t('dhcp.phaseBadge')}
          </span>
        </div>
        <div className="alert alert-info">{t('dhcp.banner')}</div>

        <div className="grid-2" style={{ marginTop: 14 }}>
          {FEATURES.map(([titleKey, descKey]) => (
            <div
              key={titleKey}
              style={{
                padding: 12,
                borderRadius: 'var(--radius)',
                border: '1px solid var(--border)',
                background: 'var(--surface-muted)',
              }}
            >
              <div style={{ fontWeight: 600, marginBottom: 4 }}>{t(titleKey)}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{t(descKey)}</div>
            </div>
          ))}
        </div>
      </div>

      {status && (status.parsed_ranges.length > 0 || status.parsed_hosts.length > 0 || status.parsed_options.length > 0) && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">{t('dhcp.parsedTitle')}</h3>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {status.parsed_ranges.map((r, i) => (
              <div key={`r-${i}`} className="mono" style={{ fontSize: 12 }}>dhcp-range={r}</div>
            ))}
            {status.parsed_hosts.map((h, i) => (
              <div key={`h-${i}`} className="mono" style={{ fontSize: 12 }}>dhcp-host={h}</div>
            ))}
            {status.parsed_options.map((o, i) => (
              <div key={`o-${i}`} className="mono" style={{ fontSize: 12 }}>dhcp-option={o}</div>
            ))}
            {status.lease_file && (
              <div className="mono" style={{ fontSize: 12 }}>dhcp-leasefile={status.lease_file}</div>
            )}
          </div>
        </div>
      )}
    </>
  );
};
