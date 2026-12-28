import React, { useState } from 'react';
import type { TimeSeriesBucket } from '../api';
import { formatTime } from '../api';
import { useI18n } from '../i18n';

interface Props {
  data: TimeSeriesBucket[];
}

export const TimeSeriesChart: React.FC<Props> = ({ data }) => {
  const { locale, t } = useI18n();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const formatBucketLabel = (b: TimeSeriesBucket): string => {
    const start = formatTime(b.minute_ts, locale).slice(0, 5);
    if (b.bucket_secs > 60) {
      const end = formatTime(b.minute_ts + b.bucket_secs, locale).slice(0, 5);
      return `${start} - ${end}`;
    }
    return start;
  };

  const width = 800;
  const height = 220;
  const padLeft = 42;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const maxTotal = Math.max(5, ...data.map((b) => b.total));
  const barStep = data.length > 0 ? innerW / data.length : innerW;
  const barW = Math.max(4, barStep * 0.62);
  const labelStride = Math.max(1, Math.ceil(data.length / 6));

  const ticks = [0, Math.round(maxTotal / 2), maxTotal];
  const activeBucket = hoverIdx !== null ? data[hoverIdx] : null;
  const anchorPct =
    hoverIdx !== null && data.length > 0
      ? ((padLeft + (hoverIdx + 0.5) * barStep) / width) * 100
      : 0;
  const showOnRight = hoverIdx !== null && hoverIdx < data.length / 2;

  return (
    <div style={{ position: 'relative' }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: '100%', height: 'auto', display: 'block' }}
        onMouseLeave={() => setHoverIdx(null)}
      >
        {ticks.map((tick) => {
          const y = padTop + innerH - (tick / maxTotal) * innerH;
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                x2={width - padRight}
                y1={y}
                y2={y}
                stroke="var(--border)"
                strokeWidth={1}
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                fill="var(--text-muted)"
                fontSize={11}
                className="tabular"
              >
                {tick}
              </text>
            </g>
          );
        })}

        {data.map((b, i) => {
          const colX = padLeft + i * barStep;
          const x = colX + (barStep - barW) / 2;
          let yCursor = padTop + innerH;

          const segments = [
            { val: b.fresh_hits, color: 'var(--success)' },
            { val: b.stale_hits, color: 'var(--amber)' },
            { val: b.local_hits, color: 'var(--info)' },
            { val: b.blocked, color: 'var(--danger)' },
            { val: b.misses, color: 'var(--purple)' },
            { val: b.timeouts, color: 'var(--orange)' },
            { val: b.errors, color: '#991b1b' },
          ];

          const isHover = hoverIdx === i;
          return (
            <g key={b.minute_ts} onMouseEnter={() => setHoverIdx(i)} style={{ cursor: 'pointer' }}>
              <rect
                x={colX}
                y={padTop}
                width={barStep}
                height={innerH}
                fill={isHover ? 'var(--surface-hover)' : 'transparent'}
              />
              {segments.map((seg, si) => {
                if (seg.val <= 0) return null;
                const h = Math.max(2, (seg.val / maxTotal) * innerH);
                yCursor -= h;
                return (
                  <rect
                    key={si}
                    x={x}
                    y={yCursor}
                    width={barW}
                    height={h}
                    rx={1}
                    fill={seg.color}
                  />
                );
              })}
              {i % labelStride === 0 && (
                <text
                  x={x + barW / 2}
                  y={height - 8}
                  textAnchor="middle"
                  fill="var(--text-muted)"
                  fontSize={11}
                  className="tabular"
                >
                  {formatTime(b.minute_ts, locale).slice(0, 5)}
                </text>
              )}
            </g>
          );
        })}
      </svg>

      {activeBucket && (
        <div
          className="chart-tooltip tabular"
          style={
            showOnRight
              ? { left: `calc(${anchorPct}% + 10px)` }
              : { right: `calc(${100 - anchorPct}% + 10px)` }
          }
        >
          <div className="chart-tooltip-header">
            <strong>{formatBucketLabel(activeBucket)}</strong>
            <span>{t('dash.chart.total', { count: activeBucket.total })}</span>
          </div>
          <div className="chart-tooltip-grid">
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--success)' }} />
              <span>{t('dash.legend.fresh')}</span>
              <strong>{activeBucket.fresh_hits}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--amber)' }} />
              <span>{t('dash.legend.stale')}</span>
              <strong>{activeBucket.stale_hits}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--info)' }} />
              <span>{t('dash.legend.local')}</span>
              <strong>{activeBucket.local_hits}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--danger)' }} />
              <span>{t('dash.legend.blocked')}</span>
              <strong>{activeBucket.blocked}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--purple)' }} />
              <span>{t('dash.legend.upstream')}</span>
              <strong>{activeBucket.misses}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: 'var(--orange)' }} />
              <span>{t('dash.legend.timeout')}</span>
              <strong>{activeBucket.timeouts}</strong>
            </div>
            <div className="chart-tooltip-item">
              <span className="legend-dot" style={{ background: '#991b1b' }} />
              <span>{t('dash.legend.error')}</span>
              <strong>{activeBucket.errors}</strong>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
