'use strict';

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  informational: 4,
  unknown: 99
};

const SEVERITY_LABELS = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Informational',
  informational: 'Informational',
  unknown: 'Unknown'
};

function isPresent(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string' && value.trim() === '') return false;
  if (Array.isArray(value) && value.length === 0) return false;
  if (value instanceof Date) return !Number.isNaN(value.getTime());
  if (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0) {
    return false;
  }
  return true;
}

function asArray(value) {
  if (!isPresent(value)) return [];
  return Array.isArray(value) ? value : [value];
}

function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeText(value, fallback = '') {
  if (!isPresent(value)) return fallback;
  return String(value);
}

function normalizeSeverity(raw) {
  if (!isPresent(raw)) return 'unknown';
  const key = String(raw).trim().toLowerCase();
  if (key === 'informational') return 'info';
  if (Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, key)) return key;
  return 'unknown';
}

function severityRank(severity) {
  return SEVERITY_ORDER[normalizeSeverity(severity)] ?? 99;
}

function severityLabel(severity) {
  const key = normalizeSeverity(severity);
  return SEVERITY_LABELS[key] || SEVERITY_LABELS.unknown;
}

function formatStatus(raw) {
  if (!isPresent(raw)) return '';
  return String(raw)
    .trim()
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function formatDate(value, options = {}) {
  if (!isPresent(value)) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return safeText(value);

  const {
    includeTime = false,
    timeZone = undefined
  } = options;

  const fmt = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    ...(includeTime
      ? { hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }
      : {}),
    ...(timeZone ? { timeZone } : {})
  });

  return fmt.format(date);
}

function formatDateTime(value) {
  if (!isPresent(value)) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return safeText(value);
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short'
  }).format(date);
}

function formatDuration(totalSeconds) {
  if (!isPresent(totalSeconds) || Number.isNaN(Number(totalSeconds))) return null;
  const s = Math.max(0, Math.round(Number(totalSeconds)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return [h ? `${h}h` : '', m || h ? `${m}m` : '', `${sec}s`].filter(Boolean).join(' ');
}

function formatShortDate(value) {
  if (!isPresent(value)) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return safeText(value);
  return new Intl.DateTimeFormat('en-CA', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).format(date);
}

function formatRiskScore(score) {
  if (!isPresent(score) && score !== 0) return null;
  const num = Number(score);
  if (Number.isNaN(num)) return safeText(score);
  return Number.isInteger(num) ? String(num) : num.toFixed(1);
}

function padNumber(n, width = 2) {
  return String(n).padStart(width, '0');
}

function humanizeKey(key) {
  return String(key)
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function humanizeCategory(category) {
  if (!isPresent(category)) return 'Other';
  const map = {
    'network-exposure': 'Network exposure',
    'transport-security': 'TLS / transport security',
    'web-security': 'HTTP / web security',
    'dns-domain-security': 'DNS / domain security',
    'email-security': 'Email security',
    'vulnerability-management': 'Vulnerable software',
    'authentication': 'Authentication',
    'information-exposure': 'Information exposure',
    'dark-web-exposure': 'Dark-web exposure'
  };
  const key = String(category).toLowerCase();
  if (map[key]) return map[key];
  return humanizeKey(category);
}

function sanitizeUrl(url) {
  if (!isPresent(url)) return null;
  const raw = String(url).trim();
  try {
    const parsed = new URL(raw);
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    return parsed.toString();
  } catch {
    // Relative or host-like values are shown as text, not links
    return null;
  }
}

function confidenceRank(confidence) {
  const key = String(confidence || '').toLowerCase();
  if (key === 'high' || key === 'confirmed') return 0;
  if (key === 'medium' || key === 'firm') return 1;
  if (key === 'low' || key === 'tentative') return 2;
  return 3;
}

function statusRank(status) {
  const key = String(status || '').toLowerCase();
  if (key === 'open' || key === 'new') return 0;
  if (key === 'in-progress' || key === 'accepted' || key === 'risk-accepted') return 1;
  if (key === 'resolved' || key === 'closed' || key === 'fixed') return 2;
  return 3;
}

function compareFindings(a, b) {
  const sev = severityRank(a.severity) - severityRank(b.severity);
  if (sev !== 0) return sev;

  const scoreA = isPresent(a.riskScore) ? Number(a.riskScore) : -1;
  const scoreB = isPresent(b.riskScore) ? Number(b.riskScore) : -1;
  if (scoreB !== scoreA) return scoreB - scoreA;

  const conf = confidenceRank(a.confidence) - confidenceRank(b.confidence);
  if (conf !== 0) return conf;

  const st = statusRank(a.status) - statusRank(b.status);
  if (st !== 0) return st;

  return (a.sourceIndex ?? 0) - (b.sourceIndex ?? 0);
}

function maxSeverity(list) {
  if (!list || list.length === 0) return null;
  return [...list].sort((a, b) => severityRank(a) - severityRank(b))[0];
}

function percent(part, total) {
  if (!total) return 0;
  return Math.round((part / total) * 1000) / 10;
}

function barWidth(count, max) {
  if (!max || !count) return 0;
  return Math.max(2, Math.round((count / max) * 100));
}

function titleCaseAssessmentType(value) {
  if (!isPresent(value)) return 'External Security Assessment';
  return String(value)
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

module.exports = {
  SEVERITY_ORDER,
  SEVERITY_LABELS,
  isPresent,
  asArray,
  escapeHtml,
  safeText,
  normalizeSeverity,
  severityRank,
  severityLabel,
  formatStatus,
  formatDate,
  formatDateTime,
  formatDuration,
  formatShortDate,
  formatRiskScore,
  padNumber,
  humanizeKey,
  humanizeCategory,
  sanitizeUrl,
  confidenceRank,
  statusRank,
  compareFindings,
  maxSeverity,
  percent,
  barWidth,
  titleCaseAssessmentType
};
