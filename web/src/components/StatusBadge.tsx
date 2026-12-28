import React from 'react';
import type { QueryStatus } from '../api';
import { useI18n } from '../i18n';

export const StatusBadge: React.FC<{ status: QueryStatus }> = ({ status }) => {
  const { t } = useI18n();
  switch (status) {
    case 'fresh_hit':
      return <span className="badge badge-fresh">{t('status.fresh_hit')}</span>;
    case 'stale_hit':
      return <span className="badge badge-stale">{t('status.stale_hit')}</span>;
    case 'local':
      return <span className="badge badge-local">{t('status.local')}</span>;
    case 'blocked':
      return <span className="badge badge-blocked">{t('status.blocked')}</span>;
    case 'upstream':
      return <span className="badge badge-upstream">{t('status.upstream')}</span>;
    case 'timeout':
      return <span className="badge badge-timeout">{t('status.timeout')}</span>;
    case 'error':
      return <span className="badge badge-error">{t('status.error')}</span>;
    default:
      return <span className="badge badge-neutral">{status}</span>;
  }
};
