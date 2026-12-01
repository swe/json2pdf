'use strict';

const { escapeHtml, severityLabel } = require('./helpers');

const SEVERITY_COLORS = {
  critical: '#DC2626',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#3B82F6',
  info: '#64748B'
};

const EXPOSURE = {
  critical: { label: 'Critical', color: '#B91C1C', fraction: 1 },
  high: { label: 'High', color: '#C2410C', fraction: 0.74 },
  medium: { label: 'Medium', color: '#B45309', fraction: 0.5 },
  low: { label: 'Low', color: '#1D4ED8', fraction: 0.24 }
};

function round(n) {
  return Math.round(n * 100) / 100;
}

function polar(cx, cy, r, deg) {
  const rad = (deg * Math.PI) / 180;
  return [round(cx + r * Math.cos(rad)), round(cy + r * Math.sin(rad))];
}

// Angles are clockwise from +x (SVG y axis points down).
function arcPath(cx, cy, r, startDeg, endDeg) {
  const [x1, y1] = polar(cx, cy, r, startDeg);
  const [x2, y2] = polar(cx, cy, r, endDeg);
  const large = endDeg - startDeg > 180 ? 1 : 0;
  return `M ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2}`;
}

/**
 * Exposure level rule when the source JSON does not provide summary.exposureLevel:
 *   critical — any critical finding scored >= 9.0, or three or more critical findings
 *   high     — any critical or high finding
 *   medium   — any medium finding
 *   low      — otherwise
 */
function deriveExposureLevel(bySeverity, maxRiskScore) {
  const critical = bySeverity.critical || 0;
  if (critical >= 3 || (critical > 0 && maxRiskScore >= 9)) return 'critical';
  if (critical > 0 || (bySeverity.high || 0) > 0) return 'high';
  if ((bySeverity.medium || 0) > 0) return 'medium';
  return 'low';
}

function exposureMeta(level) {
  return EXPOSURE[level] || EXPOSURE.low;
}

function gaugeSvg(level, { primary = '#A655F7', cobalt = '#393A84' } = {}) {
  const meta = exposureMeta(level);
  const cx = 100;
  const cy = 100;
  const r = 78;
  const start = 150;
  const sweep = 240;
  const end = start + sweep * meta.fraction;
  return `
<svg class="gauge" viewBox="0 0 200 172" width="200" height="172" role="img" aria-label="Exposure level ${escapeHtml(meta.label)}">
  <defs>
    <linearGradient id="gauge-grad" x1="0" y1="1" x2="1" y2="0">
      <stop offset="0" stop-color="${cobalt}"/>
      <stop offset="0.55" stop-color="${primary}"/>
      <stop offset="1" stop-color="${meta.color}"/>
    </linearGradient>
  </defs>
  <path d="${arcPath(cx, cy, r, start, start + sweep)}" fill="none" stroke="#ECE6F7" stroke-width="16" stroke-linecap="round"/>
  <path d="${arcPath(cx, cy, r, start, end)}" fill="none" stroke="url(#gauge-grad)" stroke-width="16" stroke-linecap="round"/>
  <text x="${cx}" y="${cy - 4}" text-anchor="middle" class="gauge-level" fill="${meta.color}">${escapeHtml(meta.label.toUpperCase())}</text>
  <text x="${cx}" y="${cy + 14}" text-anchor="middle" class="gauge-caption">EXPOSURE</text>
  <text x="${cx}" y="${cy + 26}" text-anchor="middle" class="gauge-caption">LEVEL</text>
</svg>`;
}

function spreadLabels(labels, minGap, top, bottom) {
  labels.sort((a, b) => a.y - b.y);
  for (let i = 1; i < labels.length; i += 1) {
    if (labels[i].y - labels[i - 1].y < minGap) labels[i].y = labels[i - 1].y + minGap;
  }
  const overflow = labels.length ? labels[labels.length - 1].y - bottom : 0;
  if (overflow > 0) {
    for (const l of labels) l.y -= overflow;
    for (let i = labels.length - 2; i >= 0; i -= 1) {
      if (labels[i + 1].y - labels[i].y < minGap) labels[i].y = labels[i + 1].y - minGap;
    }
  }
  for (const l of labels) l.y = Math.max(top, l.y);
  return labels;
}

/**
 * Ring chart with outside callout labels.
 * segments: [{ label, value, color }]
 */
function donutSvg(segments, { centerValue, centerLabel, width = 300, height = 190, id = 'donut' } = {}) {
  const data = segments.filter((s) => s.value > 0);
  const total = data.reduce((s, d) => s + d.value, 0);
  const cx = width / 2;
  const cy = height / 2;
  const r = 58;
  const stroke = 14;
  const gapDeg = data.length > 1 ? 7 : 0;

  let angle = -90;
  const arcs = [];
  const labels = [];
  for (const d of data) {
    const sweep = total ? (d.value / total) * 360 : 0;
    const a0 = angle + gapDeg / 2;
    const a1 = angle + sweep - gapDeg / 2;
    if (data.length === 1) {
      arcs.push(`<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${d.color}" stroke-width="${stroke}"/>`);
    } else if (a1 > a0) {
      arcs.push(`<path d="${arcPath(cx, cy, r, a0, a1)}" fill="none" stroke="${d.color}" stroke-width="${stroke}" stroke-linecap="round"/>`);
    }
    const mid = angle + sweep / 2;
    const [ax, ay] = polar(cx, cy, r + stroke / 2 + 2, mid);
    const [lx, ly] = polar(cx, cy, r + stroke / 2 + 16, mid);
    labels.push({ text: `${d.label} ${d.value}`, ax, ay, x: lx, y: ly, right: Math.cos((mid * Math.PI) / 180) >= 0 });
    angle += sweep;
  }

  const right = spreadLabels(labels.filter((l) => l.right), 13, 10, height - 6);
  const left = spreadLabels(labels.filter((l) => !l.right), 13, 10, height - 6);
  const callouts = [...right, ...left]
    .map((l) => {
      const endX = l.right ? Math.max(l.x, cx + r + stroke) + 10 : Math.min(l.x, cx - r - stroke) - 10;
      const textX = l.right ? endX + 3 : endX - 3;
      return `
  <polyline points="${l.ax},${l.ay} ${round(l.x)},${round(l.y)} ${round(endX)},${round(l.y)}" fill="none" stroke="#94A3B8" stroke-width="0.8"/>
  <circle cx="${round(endX)}" cy="${round(l.y)}" r="1.6" fill="#64748B"/>
  <text x="${round(textX)}" y="${round(l.y + 3)}" text-anchor="${l.right ? 'start' : 'end'}" class="donut-callout">${escapeHtml(l.text)}</text>`;
    })
    .join('');

  return `
<svg class="donut" id="${escapeHtml(id)}" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escapeHtml(centerLabel || 'Distribution')}">
  ${total ? '' : `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#E2E8F0" stroke-width="${stroke}"/>`}
  ${arcs.join('\n  ')}
  ${callouts}
  <text x="${cx}" y="${cy + 2}" text-anchor="middle" class="donut-value">${escapeHtml(centerValue ?? total)}</text>
  ${String(centerLabel || '')
    .split('\n')
    .map((line, i) => `<text x="${cx}" y="${cy + 16 + i * 10}" text-anchor="middle" class="donut-caption">${escapeHtml(line)}</text>`)
    .join('')}
</svg>`;
}

function severityDonut(bySeverity, total) {
  const segments = ['critical', 'high', 'medium', 'low', 'info'].map((key) => ({
    label: key === 'info' ? 'Info' : severityLabel(key),
    value: bySeverity[key] || 0,
    color: SEVERITY_COLORS[key]
  }));
  return donutSvg(segments, {
    centerValue: total,
    centerLabel: 'FINDINGS',
    id: 'severity-donut'
  });
}

module.exports = {
  SEVERITY_COLORS,
  deriveExposureLevel,
  exposureMeta,
  gaugeSvg,
  donutSvg,
  severityDonut
};
