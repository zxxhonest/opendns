import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n';

export interface ReturnTypeSlice {
  key: 'cache' | 'upstream' | 'local' | 'blocked' | 'timeout' | 'error';
  label: string;
  count: number;
  color: string;
  sub?: string;
}

interface Props {
  slices: ReturnTypeSlice[];
  total: number;
  rangeLabel: string;
}

/**
 * Allocates exactly 100 cells for a 10x10 waffle chart using the Largest Remainder Method.
 * Every category with count > 0 is guaranteed at least 1 visible cell so rare timeouts/errors stay visible.
 */
function allocateWaffleCells(slices: ReturnTypeSlice[], total: number): number[] {
  const counts = new Array<number>(slices.length).fill(0);
  if (total <= 0) return counts;

  const remainders: { idx: number; rem: number }[] = [];
  let sum = 0;

  for (let i = 0; i < slices.length; i++) {
    const val = slices[i].count;
    if (val <= 0) continue;
    const exact = (val / total) * 100;
    const floored = Math.floor(exact);
    counts[i] = floored;
    sum += floored;
    remainders.push({ idx: i, rem: exact - floored });
  }

  remainders.sort((a, b) => b.rem - a.rem);
  let left = 100 - sum;
  for (let i = 0; i < remainders.length && left > 0; i++) {
    counts[remainders[i].idx] += 1;
    left -= 1;
  }

  // Ensure any non-zero category has at least 1 cell by borrowing from the largest category (> 1)
  for (let i = 0; i < slices.length; i++) {
    if (slices[i].count > 0 && counts[i] === 0) {
      let donor = -1;
      for (let j = 0; j < slices.length; j++) {
        if (counts[j] > 1 && (donor === -1 || counts[j] > counts[donor])) {
          donor = j;
        }
      }
      if (donor !== -1) {
        counts[donor] -= 1;
        counts[i] = 1;
      }
    }
  }

  return counts;
}

export const ReturnTypeChart: React.FC<Props> = ({ slices, total, rangeLabel }) => {
  const { t } = useI18n();
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const cellAlloc = useMemo(() => allocateWaffleCells(slices, total), [slices, total]);

  const waffleCells = useMemo(() => {
    const list: { key: string; label: string; color: string; count: number }[] = [];
    if (total <= 0) return list;
    for (let i = 0; i < slices.length; i++) {
      for (let c = 0; c < cellAlloc[i]; c++) {
        list.push({
          key: slices[i].key,
          label: slices[i].label,
          color: slices[i].color,
          count: slices[i].count,
        });
      }
    }
    return list;
  }, [slices, cellAlloc, total]);

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="card-header">
        <h2 className="card-title">{t('dash.return.title')}</h2>
        <span className="card-sub tabular">
          {t('dash.return.summary', { range: rangeLabel, total: total.toLocaleString() })}
        </span>
      </div>

      <div className="return-visual-layout" onMouseLeave={() => setHoveredKey(null)}>
        <div className="waffle-wrap">
          <div className="waffle-grid">
            {total <= 0
              ? Array.from({ length: 100 }).map((_, idx) => (
                  <div key={idx} className="waffle-cell empty" />
                ))
              : waffleCells.map((cell, idx) => {
                  const isActive = hoveredKey === cell.key;
                  const isDim = hoveredKey !== null && !isActive;
                  const pct = ((cell.count / total) * 100).toFixed(1);
                  return (
                    <div
                      key={idx}
                      className={`waffle-cell ${isActive ? 'active' : ''} ${isDim ? 'dim' : ''}`}
                      style={{ background: cell.color }}
                      onMouseEnter={() => setHoveredKey(cell.key)}
                      title={`${cell.label}: ${cell.count.toLocaleString()} (${pct}%)`}
                    />
                  );
                })}
          </div>
          {total <= 0 && <div className="waffle-empty-label">{t('dash.return.empty')}</div>}
        </div>

        <div className="return-legend-list">
          {slices.map((s) => {
            const pct = total > 0 ? (s.count / total) * 100 : 0;
            const isActive = hoveredKey === s.key;
            const isDim = hoveredKey !== null && !isActive;
            return (
              <div
                key={s.key}
                className={`return-legend-row ${isActive ? 'active' : ''} ${isDim ? 'dim' : ''}`}
                onMouseEnter={() => setHoveredKey(s.key)}
              >
                <div className="return-legend-left">
                  <span className="return-legend-swatch" style={{ background: s.color }} />
                  <div style={{ minWidth: 0 }}>
                    <div className="return-legend-name">{s.label}</div>
                    {s.sub && <div className="return-legend-sub tabular">{s.sub}</div>}
                  </div>
                </div>
                <div className="return-legend-right">
                  <span className="return-legend-count mono">{s.count.toLocaleString()}</span>
                  <span className="return-legend-pct mono">{pct.toFixed(1)}%</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
