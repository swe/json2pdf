'use strict';

const {
  isPresent,
  compareFindings,
  severityRank,
  severityLabel,
  maxSeverity,
  formatRiskScore,
  humanizeCategory,
  barWidth,
  formatDate
} = require('../helpers');
const {
  deriveExposureLevel,
  exposureMeta,
  gaugeSvg,
  donutSvg,
  severityDonut
} = require('../charts');
const { confidentialityFor } = require('../brand');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function emptyCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function slug(value) {
  return String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

function assetRow(f) {
  const location = f.url || f.evidence.matchedAt || f.path || f.resource || '';
  return {
    findingId: f.source.findingId || f.id,
    asset: f.host || f.ipAddress || f.resource || 'Unknown asset',
    ipAddress: f.ipAddress,
    service: f.service,
    location: location && location !== f.host ? location : '',
    severity: f.severity,
    severityLabel: f.severityLabel,
    riskScoreLabel: f.riskScoreLabel
  };
}

/**
 * Group findings into weaknesses. Findings sharing ragnarok.weaknessId (or, when
 * absent, an identical title) are one weakness with several affected assets.
 */
function groupWeaknesses(findings) {
  const groups = new Map();
  for (const f of [...findings].sort(compareFindings)) {
    const key = f.weaknessId || `title:${f.title.toLowerCase()}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }

  const critHighTotal = findings.filter((f) => f.isCriticalOrHigh).length;

  const list = [...groups.entries()].map(([key, members]) => {
    const top = members[0];
    const severity = maxSeverity(members.map((m) => m.severity)) || 'unknown';
    const scores = members.map((m) => m.riskScore).filter((s) => s !== null && !Number.isNaN(s));
    const riskScore = scores.length ? Math.max(...scores) : null;

    const impactTypes = [...new Set(members.flatMap((m) => m.classification.impactTypes))];
    const refs = [];
    const seen = new Set();
    for (const r of members.flatMap((m) => m.remediation.references)) {
      const k = r.href || r.title;
      if (seen.has(k)) continue;
      seen.add(k);
      refs.push(r);
    }

    const firstSeen = members
      .map((m) => m.timestamps.firstSeenAt)
      .filter(isPresent)
      .sort()[0];
    const owners = [...new Set(members.map((m) => m.remediation.owner).filter(Boolean))];
    const hosts = [...new Set(members.map((m) => m.host || m.ipAddress).filter(Boolean))];
    const steps = top.remediation.steps;
    const solution = top.remediation.solution;
    const isCriticalOrHigh = severity === 'critical' || severity === 'high';
    const riskScoreLabel = formatRiskScore(riskScore);
    const facts = [
      riskScoreLabel !== null ? `${riskScoreLabel} Risk Score` : null,
      top.confidenceLabel ? `${top.confidenceLabel} Confidence` : null,
      `${members.length} Affected Asset${members.length === 1 ? '' : 's'}`,
      owners.length ? `Owner: ${owners.join(', ')}` : null
    ].filter(Boolean);

    return {
      facts,
      key,
      anchor: `w-${slug(top.weaknessId || top.source.findingId || top.title)}`,
      id: top.weaknessId || top.source.findingId || top.id,
      title: top.title,
      summary: top.summary,
      description: top.description,
      impact: top.impact,
      severity,
      severityLabel: severityLabel(severity),
      riskScore,
      riskScoreLabel,
      confidenceLabel: top.confidenceLabel,
      typeLabel: top.weaknessTypeLabel,
      category: top.category,
      categoryLabel: top.categoryLabel,
      count: members.length,
      hosts,
      firstSeenLabel: firstSeen ? members.find((m) => m.timestamps.firstSeenAt === firstSeen).firstSeenLabel : null,
      impactTypes,
      solution,
      showSolution: Boolean(solution) && !steps.includes(solution),
      steps,
      owner: owners.join(', '),
      validation: top.remediation.validation,
      references: refs,
      frameworkMappings: top.classification.frameworkMappings,
      assets: members.map(assetRow),
      proofs: members
        .filter((m) => m.evidence.hasEvidence)
        .map((m) => ({ asset: assetRow(m), evidence: m.evidence })),
      isCriticalOrHigh,
      critHighShare:
        isCriticalOrHigh && critHighTotal
          ? Math.round((members.length / critHighTotal) * 100)
          : null,
      synthetic: members.some((m) => m.synthetic)
    };
  });

  list.sort((a, b) => {
    const sev = severityRank(a.severity) - severityRank(b.severity);
    if (sev !== 0) return sev;
    if ((b.riskScore ?? -1) !== (a.riskScore ?? -1)) return (b.riskScore ?? -1) - (a.riskScore ?? -1);
    return b.count - a.count;
  });
  return list;
}

function ownerPlan(findings) {
  const byOwner = new Map();
  for (const f of findings) {
    const owner = f.remediation.owner || 'Unassigned';
    if (!byOwner.has(owner)) byOwner.set(owner, { owner, counts: emptyCounts(), total: 0, top: null });
    const row = byOwner.get(owner);
    if (row.counts[f.severity] !== undefined) row.counts[f.severity] += 1;
    row.total += 1;
    if (!row.top || compareFindings(f, row.top) < 0) row.top = f;
  }
  return [...byOwner.values()]
    .map((r) => ({
      owner: r.owner,
      counts: r.counts,
      total: r.total,
      topTitle: r.top.title,
      topSeverity: r.top.severity,
      topSeverityLabel: r.top.severityLabel
    }))
    .sort(
      (a, b) =>
        b.counts.critical - a.counts.critical ||
        b.counts.high - a.counts.high ||
        b.total - a.total ||
        a.owner.localeCompare(b.owner)
    );
}

function categoryRows(findings) {
  const map = new Map();
  for (const f of findings) {
    const key = f.category || 'other';
    map.set(key, (map.get(key) || 0) + 1);
  }
  const rows = [...map.entries()]
    .map(([key, count]) => ({ key, label: humanizeCategory(key), count }))
    .sort((a, b) => b.count - a.count);
  const max = rows.reduce((m, r) => Math.max(m, r.count), 0);
  return rows.map((r) => ({ ...r, barWidth: barWidth(r.count, max) }));
}

function exposureView(report, brand) {
  const maxRisk = report.findings.reduce(
    (m, f) => (f.riskScore !== null && f.riskScore > m ? f.riskScore : m),
    0
  );
  const provided = report.metadata.exposureLevel;
  const level = provided || deriveExposureLevel(report.summary.bySeverity, maxRisk);
  const meta = exposureMeta(level);
  const { critical, high } = report.summary.bySeverity;
  const topCategory = categoryRows(report.findings)[0];

  let rationale = report.metadata.exposureRationale;
  if (!rationale) {
    const parts = [];
    if (critical || high) {
      parts.push(
        `This exposure level reflects <strong>${critical} critical</strong> and <strong>${high} high</strong> severity findings`
      );
    } else {
      parts.push('No critical or high severity findings were identified');
    }
    if (maxRisk) parts[0] += `, with a highest observed risk score of <strong>${formatRiskScore(maxRisk)}</strong>`;
    parts[0] += '.';
    if (topCategory) {
      parts.push(
        `Findings are most concentrated in <strong>${topCategory.label}</strong> (${topCategory.count} findings).`
      );
    }
    rationale = parts.join(' ');
  }

  return {
    level,
    label: meta.label,
    color: meta.color,
    derived: !provided,
    rationaleHtml: rationale,
    rationaleIsHtml: !report.metadata.exposureRationale,
    gaugeSvg: gaugeSvg(level, { primary: brand.colors.primary, cobalt: brand.colors.cobalt })
  };
}

function identitiesView(report) {
  const dw = report.darkWeb;
  if (!dw.present) return { present: false };
  const rows = [...dw.exposures]
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
    .slice(0, 5);
  const counted = { plaintext: 0, hashed: 0, other: 0 };
  for (const e of dw.exposures) {
    const kind = String(e.secretKind || '').toLowerCase();
    if (kind === 'plaintext') counted.plaintext += 1;
    else if (kind === 'hash' || kind === 'hashed') counted.hashed += 1;
    else counted.other += 1;
  }
  const s = dw.summary || {};
  const plaintext = s.plaintext ?? counted.plaintext;
  const hashed = s.hashed ?? counted.hashed;
  const accounts = s.accounts ?? dw.exposures.length;
  return {
    present: true,
    rows,
    accounts,
    sources: s.sources ?? new Set(dw.exposures.map((e) => e.source).filter(Boolean)).size,
    plaintext,
    hashed,
    donutSvg: donutSvg(
      [
        { label: 'Plaintext', value: plaintext, color: '#DC2626' },
        { label: 'Hashed', value: hashed, color: '#A655F7' },
        { label: 'Other', value: counted.other && !dw.summary ? counted.other : 0, color: '#94A3B8' }
      ],
      { centerValue: accounts, centerLabel: 'EXPOSED\nACCOUNTS', id: 'identity-donut', height: 170 }
    )
  };
}

function metaItems(report) {
  const m = report.metadata;
  return [
    { label: 'Started', value: m.startedAtLabel },
    { label: 'Completed', value: m.completedAtLabel },
    { label: 'Duration', value: m.durationLabel },
    { label: 'Initiated by', value: m.initiatedBy },
    { label: 'For client', value: m.client },
    { label: 'Domain', value: m.domain, mono: true },
    { label: 'Hosts assessed', value: m.hostsAssessed ?? report.scope.assetCount },
    { label: 'Scan ID', value: m.scanId, mono: true },
    { label: 'Report date', value: m.reportDateLabel }
  ].filter((i) => isPresent(i.value) || i.value === 0);
}

function kpiTiles(report) {
  const k = report.kpis;
  const tiles = [
    { icon: 'bug', value: k.total, label: 'Findings' },
    { icon: 'shield', value: (k.critical || 0) + (k.high || 0), label: 'Critical + High', accent: true },
    {
      icon: 'server',
      value: report.metadata.hostsAssessed ?? report.scope.assetCount,
      label: 'Assets Assessed'
    }
  ];
  if (report.darkWeb.present) {
    tiles.push({ icon: 'key', value: k.darkWeb, label: 'Exposed Identities' });
  } else {
    tiles.push({ icon: 'globe', value: k.subdomains || 0, label: 'Subdomains' });
  }
  return tiles;
}

function topWeaknessItems(weaknesses, n) {
  return weaknesses.slice(0, n).map((w) => {
    const others = w.hosts.length - 1;
    const affecting = w.hosts.length
      ? `${w.hosts[0]}${others > 0 ? ` and ${others} other asset${others > 1 ? 's' : ''}` : ''}`
      : '';
    return {
      id: w.id,
      anchor: w.anchor,
      title: w.title,
      affecting,
      severity: w.severity,
      severityLabel: w.severityLabel,
      riskScoreLabel: w.riskScoreLabel,
      text: w.impact || w.summary || w.description
    };
  });
}

function coverView(report, brand, subtitle) {
  const m = report.metadata;
  const lines = [];
  const project = [m.assessmentName || m.domain, m.assessmentTypeLabel].filter(Boolean).join(' | ');
  if (project) lines.push(project);
  if (m.client) lines.push(m.client);
  lines.push(m.scanDateLabel || m.reportDateLabel);
  return {
    kicker: brand.product,
    title: m.documentTitle,
    subtitle,
    lines,
    contacts: brand.contacts,
    confidentiality: confidentialityFor(brand, m.client),
    logo: brand.assets.logoOnDark,
    coverArt: brand.assets.coverArt
  };
}

function summaryView(report, brand, weaknesses) {
  return {
    metaItems: metaItems(report),
    tiles: kpiTiles(report),
    exposure: exposureView(report, brand),
    severityDonutSvg: severityDonut(report.summary.bySeverity, report.summary.total),
    categoryRows: categoryRows(report.findings),
    topWeaknesses: topWeaknessItems(weaknesses, 5),
    identities: identitiesView(report),
    assessmentBasis: report.metadata.assessmentBasis,
    summaryNote: report.metadata.summaryNote
  };
}

function baseView(report, brand, kind, docTitle) {
  const weaknesses = groupWeaknesses(report.findings);
  return {
    kind,
    docTitle,
    brand,
    meta: report.metadata,
    report,
    weaknesses,
    ownerPlan: ownerPlan(report.findings),
    cover: coverView(report, brand, docTitle),
    summary: summaryView(report, brand, weaknesses),
    generatedLabel: formatDate(report.metadata.generatedAt)
  };
}

/**
 * Table of contents builder: headings register themselves in order and receive
 * hierarchical numbers ("2", "2.3", "2.3.1"). Only entries up to tocDepth are listed.
 */
function createOutline({ numbered = true, tocDepth = 2 } = {}) {
  const counters = [];
  const entries = [];
  return {
    entries,
    add(level, title, id, extra = {}) {
      counters.length = level;
      counters[level - 1] = (counters[level - 1] || 0) + 1;
      for (let i = 0; i < level - 1; i += 1) counters[i] = counters[i] || 1;
      const number = numbered ? counters.slice(0, level).join('.') : '';
      const entry = { id, title, level, number, inToc: level <= tocDepth, ...extra };
      entries.push(entry);
      return entry;
    },
    group(title, extra = {}) {
      const entry = { title, level: 0, isGroup: true, inToc: true, ...extra };
      entries.push(entry);
      return entry;
    },
    get toc() {
      return entries.filter((e) => e.inToc);
    }
  };
}

module.exports = {
  SEVERITIES,
  slug,
  groupWeaknesses,
  ownerPlan,
  categoryRows,
  baseView,
  createOutline
};
