import React, { useEffect, useState } from 'react';
import { CheckCircle2, FileCode2, Save } from 'lucide-react';
import { apiFetch } from '../api';
import type { ConfigError, ConfigResponse, ConfigValidationResponse } from '../api';
import { useI18n } from '../i18n';
import type { MessageKey } from '../i18n/zh';

const DIRECTIVE_DOCS: [string, MessageKey][] = [
  ['port=53', 'config.doc.port'],
  ['server=223.5.5.5', 'config.doc.server'],
  ['upstream-group=cn,223.5.5.5,...', 'config.doc.group'],
  ['server=/example.com/@overseas', 'config.doc.domainServer'],
  ['geosite-file=./data/geosite.dat', 'config.doc.geositeFile'],
  ['geosite-text=cn:./cn.txt', 'config.doc.geositeText'],
  ['geosite-rule=cn,@cn', 'config.doc.geositeRule'],
  ['blocklist-file=./ads.txt', 'config.doc.blocklist'],
  ['address=/ad.com/#', 'config.doc.address'],
  ['host-record=nas.lan,192.168.1.10', 'config.doc.hostRecord'],
  ['optimistic-cache=true', 'config.doc.optimistic'],
  ['serve-stale-ttl=259200', 'config.doc.serveStaleTtl'],
  ['prefetch=true', 'config.doc.prefetch'],
  ['cache-persist-file=data/cache.json', 'config.doc.persist'],
  ['dhcp-range=...', 'config.doc.dhcpRange'],
  ['dhcp-host=...', 'config.doc.dhcpHost'],
  ['enable-ra', 'config.doc.enableRa'],
];

export const ConfigEditor: React.FC = () => {
  const { t } = useI18n();
  const [content, setContent] = useState('');
  const [path, setPath] = useState('');
  const [errors, setErrors] = useState<ConfigError[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [messageKey, setMessageKey] = useState<'config.validOk' | 'config.savedOk' | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    apiFetch<ConfigResponse>('/api/config')
      .then((res) => {
        setPath(res.path);
        setContent(res.content);
      })
      .catch((e: Error) => {
        setErrors([{ file: null, line: 0, message: e.message }]);
      });
  }, []);

  const validate = async () => {
    setBusy(true);
    setMessageKey(null);
    try {
      const res = await apiFetch<ConfigValidationResponse>('/api/config/validate', {
        method: 'POST',
        body: JSON.stringify({ content }),
      });
      setErrors(res.errors);
      setWarnings(res.warnings);
      if (res.valid) {
        setMessageKey('config.validOk');
      }
    } catch (e) {
      setErrors([{ file: null, line: 0, message: (e as Error).message }]);
    } finally {
      setBusy(false);
    }
  };

  const saveAndReload = async () => {
    setBusy(true);
    setMessageKey(null);
    try {
      const res = await apiFetch<{ ok: boolean; message: string; warnings: string[] }>('/api/config', {
        method: 'PUT',
        body: JSON.stringify({ content }),
      });
      setErrors([]);
      setWarnings(res.warnings || []);
      setMessageKey('config.savedOk');
    } catch (e) {
      const errObj = e as Error & { data?: { errors?: ConfigError[]; warnings?: string[] } };
      setErrors(errObj.data?.errors ?? [{ file: null, line: 0, message: errObj.message }]);
      setWarnings(errObj.data?.warnings ?? []);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid-2" style={{ gridTemplateColumns: 'minmax(0, 2fr) minmax(280px, 1fr)' }}>
      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <div>
            <h2 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <FileCode2 size={15} color="var(--primary)" /> {t('config.title')}
            </h2>
            <div className="card-sub mono">{path || 'opendns.conf'}</div>
          </div>
          <div className="toolbar">
            <button className="btn btn-sm" onClick={validate} disabled={busy}>
              <CheckCircle2 size={14} /> {t('config.validate')}
            </button>
            <button className="btn btn-sm btn-primary" onClick={saveAndReload} disabled={busy}>
              <Save size={14} /> {t('config.saveReload')}
            </button>
          </div>
        </div>

        {messageKey && <div className="alert alert-success" style={{ marginBottom: 10 }}>{t(messageKey)}</div>}

        {errors.length > 0 && (
          <div className="alert alert-error" style={{ marginBottom: 10 }}>
            <strong>{t('config.validationFailed')}</strong>
            {errors.map((err, i) => (
              <div key={i} className="mono" style={{ fontSize: 12 }}>
                {err.line > 0 ? t('config.linePrefix', { line: err.line }) : ''}{err.message}
              </div>
            ))}
          </div>
        )}

        {warnings.length > 0 && (
          <div className="alert alert-warn" style={{ marginBottom: 10 }}>
            <strong>{t('config.warningsTitle')}</strong>
            {warnings.map((w, i) => (
              <div key={i} style={{ fontSize: 12 }}>{w}</div>
            ))}
          </div>
        )}

        <textarea
          className="textarea mono"
          style={{ minHeight: 520, fontSize: 13 }}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          spellCheck={false}
        />
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">{t('config.docsTitle')}</h3>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {DIRECTIVE_DOCS.map(([code, descKey]) => (
            <div
              key={code}
              style={{
                padding: '7px 9px',
                borderRadius: 'var(--radius)',
                border: '1px solid var(--border)',
                background: 'var(--surface-muted)',
              }}
            >
              <div className="mono" style={{ fontSize: 12, fontWeight: 600, color: 'var(--primary)' }}>{code}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>{t(descKey)}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
