import React, { useEffect, useState } from 'react';
import {
  Database,
  FileCode2,
  KeyRound,
  LayoutDashboard,
  ListFilter,
  Menu,
  Moon,
  Network,
  RefreshCw,
  Route,
  Sun,
} from 'lucide-react';
import { AUTH_REQUIRED_EVENT, apiFetch, formatUptime, getStoredToken } from './api';
import type { OverviewResponse } from './api';
import { BrandIcon } from './components/BrandIcon';
import { TokenModal } from './components/TokenModal';
import { useI18n } from './i18n';
import type { MessageKey } from './i18n/zh';
import { Dashboard } from './pages/Dashboard';
import { QueryLogs } from './pages/QueryLogs';
import { CacheInspector } from './pages/CacheInspector';
import { UpstreamsRouting } from './pages/UpstreamsRouting';
import { ConfigEditor } from './pages/ConfigEditor';
import { DhcpPreview } from './pages/DhcpPreview';

type TabKey = 'overview' | 'logs' | 'cache' | 'routing' | 'config' | 'dhcp';

const NAV_ITEMS: { key: TabKey; labelKey: MessageKey; icon: React.ReactNode; badgeKey?: MessageKey }[] = [
  { key: 'overview', labelKey: 'app.nav.overview', icon: <LayoutDashboard size={17} /> },
  { key: 'logs', labelKey: 'app.nav.logs', icon: <ListFilter size={17} /> },
  { key: 'cache', labelKey: 'app.nav.cache', icon: <Database size={17} /> },
  { key: 'routing', labelKey: 'app.nav.routing', icon: <Route size={17} /> },
  { key: 'config', labelKey: 'app.nav.config', icon: <FileCode2 size={17} /> },
  { key: 'dhcp', labelKey: 'app.nav.dhcp', icon: <Network size={17} /> },
];

export default function App() {
  const { locale, setLocale, t } = useI18n();
  const [tab, setTab] = useState<TabKey>('overview');
  const [theme, setTheme] = useState<'light' | 'dark'>(
    () => (localStorage.getItem('opendns_theme') === 'dark' ? 'dark' : 'light'),
  );
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshTick, setRefreshTick] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [statusMeta, setStatusMeta] = useState<{ online: boolean; uptime: number; qps: number; version: string }>({
    online: false,
    uptime: 0,
    qps: 0,
    version: '0.1.0',
  });
  const [reloadToast, setReloadToast] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [authRequired, setAuthRequired] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [hasToken, setHasToken] = useState(() => Boolean(getStoredToken()));
  const [authEpoch, setAuthEpoch] = useState(0);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('opendns_theme', theme);
  }, [theme]);

  useEffect(() => {
    const onAuthRequired = () => setAuthRequired(true);
    window.addEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
  }, []);

  useEffect(() => {
    if (!autoRefresh || authRequired) return;
    const timer = window.setInterval(() => setRefreshTick((tick) => tick + 1), 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, authRequired]);

  useEffect(() => {
    apiFetch<OverviewResponse>('/api/overview')
      .then((ov) => {
        setAuthRequired(false);
        setStatusMeta({
          online: true,
          uptime: ov.metrics.uptime_secs,
          qps: ov.metrics.qps,
          version: ov.version,
        });
      })
      .catch((e: Error & { status?: number }) => {
        if (e.status === 401) {
          setAuthRequired(true);
        }
        setStatusMeta((s) => ({ ...s, online: false }));
      });
  }, [refreshTick]);

  const handleReload = async () => {
    try {
      await apiFetch('/api/config/reload', { method: 'POST' });
      setReloadToast({ kind: 'ok', text: t('app.reloadSuccess') });
      setRefreshTick((tick) => tick + 1);
    } catch (e) {
      setReloadToast({ kind: 'err', text: t('app.reloadFailed', { error: (e as Error).message }) });
    }
    window.setTimeout(() => setReloadToast(null), 3000);
  };

  const toggleTheme = () => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'));

  const handleAuthenticated = () => {
    setHasToken(Boolean(getStoredToken()));
    setAuthRequired(false);
    setAuthModalOpen(false);
    setAuthEpoch((v) => v + 1);
    setRefreshTick((tick) => tick + 1);
  };

  const handleTokenCleared = () => {
    setHasToken(false);
    setAuthModalOpen(false);
    setAuthEpoch((v) => v + 1);
    setRefreshTick((tick) => tick + 1);
  };

  const currentNav = NAV_ITEMS.find((n) => n.key === tab)!;

  if (authRequired) {
    return (
      <TokenModal
        mode="gate"
        hasStoredToken={hasToken}
        onAuthenticated={handleAuthenticated}
        onCleared={handleTokenCleared}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileMenuOpen ? 'open' : ''}`}>
        <div className="sidebar-brand">
          <BrandIcon size={34} />
          <div>
            <div className="brand-title">OpenDNS</div>
            <div className="brand-sub">{t('app.brandSub', { version: statusMeta.version })}</div>
          </div>
        </div>
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              className={`nav-item ${tab === item.key ? 'active' : ''}`}
              onClick={() => {
                setTab(item.key);
                setMobileMenuOpen(false);
              }}
            >
              {item.icon}
              <span>{t(item.labelKey)}</span>
              {item.badgeKey && <span className="nav-badge">{t(item.badgeKey)}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer tabular">
          <div>{t('app.uptime', { value: formatUptime(statusMeta.uptime) })}</div>
          <div>{t('app.liveQps', { value: statusMeta.qps.toFixed(1) })}</div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="btn btn-icon mobile-menu-btn"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label={t('app.menuToggle')}
            >
              <Menu size={16} />
            </button>
            <h1 className="page-title">{t(currentNav.labelKey)}</h1>
            <span className="status-pill tabular">
              <span className={`status-dot ${statusMeta.online ? '' : 'offline'}`} />
              {statusMeta.online
                ? t('app.online', { qps: statusMeta.qps.toFixed(1) })
                : t('app.offline')}
            </span>
            {reloadToast && (
              <span className={`badge ${reloadToast.kind === 'ok' ? 'badge-fresh' : 'badge-error'}`}>
                {reloadToast.text}
              </span>
            )}
          </div>

          <div className="topbar-right">
            <button
              className={`btn btn-sm ${autoRefresh ? 'btn-active' : ''}`}
              onClick={() => setAutoRefresh((v) => !v)}
            >
              {t('app.autoRefresh', { state: autoRefresh ? t('app.on') : t('app.off') })}
            </button>
            <button
              className="btn btn-sm"
              onClick={() => setRefreshTick((tick) => tick + 1)}
              title={t('app.refreshNow')}
              aria-label={t('app.refreshNow')}
            >
              <RefreshCw size={14} />
            </button>
            <button className="btn btn-sm" onClick={handleReload}>
              {t('app.reloadConfig')}
            </button>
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
              className={`btn btn-icon ${hasToken ? 'btn-active' : ''}`}
              onClick={() => setAuthModalOpen(true)}
              title={t('auth.manageBtn')}
              aria-label={t('auth.manageBtn')}
            >
              <KeyRound size={15} />
            </button>
            <button
              className="btn btn-icon"
              onClick={toggleTheme}
              title={t('app.themeToggle')}
              aria-label={t('app.themeToggle')}
            >
              {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
            </button>
          </div>
        </header>

        <main className="content" key={authEpoch}>
          {tab === 'overview' && <Dashboard refreshTick={refreshTick} />}
          {tab === 'logs' && <QueryLogs refreshTick={refreshTick} />}
          {tab === 'cache' && <CacheInspector refreshTick={refreshTick} />}
          {tab === 'routing' && <UpstreamsRouting refreshTick={refreshTick} />}
          {tab === 'config' && <ConfigEditor />}
          {tab === 'dhcp' && <DhcpPreview refreshTick={refreshTick} />}
        </main>
      </div>

      {authModalOpen && (
        <TokenModal
          mode="modal"
          hasStoredToken={hasToken}
          onAuthenticated={handleAuthenticated}
          onCleared={handleTokenCleared}
          onClose={() => setAuthModalOpen(false)}
          theme={theme}
          onToggleTheme={toggleTheme}
        />
      )}
    </div>
  );
}
