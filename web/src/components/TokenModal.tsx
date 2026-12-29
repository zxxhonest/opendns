import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, Moon, Sun, Trash2 } from 'lucide-react';
import { clearStoredToken, setStoredToken } from '../api';
import { useI18n } from '../i18n';
import { BrandIcon } from './BrandIcon';

interface Props {
  mode: 'gate' | 'modal';
  hasStoredToken: boolean;
  onAuthenticated: () => void;
  onCleared: () => void;
  onClose?: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}

export const TokenModal: React.FC<Props> = ({
  mode,
  hasStoredToken,
  onAuthenticated,
  onCleared,
  onClose,
  theme,
  onToggleTheme,
}) => {
  const { locale, setLocale, t } = useI18n();
  const [token, setToken] = useState('');
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError(t('auth.emptyToken'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/overview', {
        headers: { Authorization: `Bearer ${trimmed}` },
      });
      if (res.ok) {
        setStoredToken(trimmed);
        setToken('');
        onAuthenticated();
        return;
      }
      if (res.status === 401) {
        setError(t('auth.invalidToken'));
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
      setError(data?.error || data?.message || `HTTP ${res.status}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleClear = () => {
    clearStoredToken();
    setToken('');
    setError(null);
    onCleared();
  };

  const card = (
    <form className="auth-card" onSubmit={handleSubmit}>
      <div className="auth-brand">
        <BrandIcon size={36} />
        <div>
          <h2 className="auth-title">{t('auth.title')}</h2>
          <div className="card-sub">OpenDNS</div>
        </div>
      </div>

      <p className="auth-sub">{t('auth.subtitle')}</p>
      {mode === 'modal' && hasStoredToken && (
        <div className="alert alert-info" style={{ fontSize: 12 }}>
          {t('auth.savedHint')}
        </div>
      )}

      <div className="input-password-wrap">
        <input
          className="input mono"
          type={show ? 'text' : 'password'}
          placeholder={t('auth.placeholder')}
          value={token}
          autoFocus
          autoComplete="current-password"
          onChange={(e) => {
            setToken(e.target.value);
            if (error) setError(null);
          }}
        />
        <button
          type="button"
          className="btn btn-icon input-password-toggle"
          onClick={() => setShow((v) => !v)}
          aria-label={show ? t('auth.hideToken') : t('auth.showToken')}
          title={show ? t('auth.hideToken') : t('auth.showToken')}
        >
          {show ? <EyeOff size={15} /> : <Eye size={15} />}
        </button>
      </div>

      {error && (
        <div className="alert alert-error" style={{ fontSize: 12 }}>
          {error}
        </div>
      )}

      <div className="auth-actions">
        {mode === 'modal' && hasStoredToken ? (
          <button type="button" className="btn btn-sm btn-danger" onClick={handleClear} disabled={busy}>
            <Trash2 size={14} /> {t('auth.clearBtn')}
          </button>
        ) : (
          <span />
        )}
        <div style={{ display: 'inline-flex', gap: 8 }}>
          {mode === 'modal' && onClose && (
            <button type="button" className="btn btn-sm" onClick={onClose} disabled={busy}>
              {t('auth.cancel')}
            </button>
          )}
          <button type="submit" className="btn btn-sm btn-primary" disabled={busy}>
            <KeyRound size={14} /> {busy ? t('auth.verifying') : t('auth.submit')}
          </button>
        </div>
      </div>
    </form>
  );

  if (mode === 'gate') {
    return (
      <div className="auth-screen">
        <div className="auth-topbar">
          <div className="segmented segmented-muted" role="group" aria-label={t('app.langAria')}>
            <button
              type="button"
              className={`segmented-btn ${locale === 'zh' ? 'active' : ''}`}
              style={{ padding: '3px 8px' }}
              onClick={() => setLocale('zh')}
            >
              中
            </button>
            <button
              type="button"
              className={`segmented-btn ${locale === 'en' ? 'active' : ''}`}
              style={{ padding: '3px 8px' }}
              onClick={() => setLocale('en')}
            >
              EN
            </button>
          </div>
          <button
            type="button"
            className="btn btn-icon"
            onClick={onToggleTheme}
            title={t('app.themeToggle')}
            aria-label={t('app.themeToggle')}
          >
            {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
          </button>
        </div>
        {card}
      </div>
    );
  }

  return (
    <div
      className="auth-backdrop"
      role="dialog"
      aria-modal="true"
      onClick={(e) => {
        if (e.target === e.currentTarget && onClose) onClose();
      }}
    >
      {card}
    </div>
  );
};
