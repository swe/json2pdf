'use strict';

const {
  isPresent,
  asArray,
  safeText,
  normalizeSeverity,
  severityLabel,
  formatStatus,
  formatDate,
  formatShortDate,
  formatRiskScore,
  humanizeCategory,
  sanitizeUrl,
  titleCaseAssessmentType
} = require('./helpers');

function classificationItems(list) {
  return asArray(list)
    .map((item) => {
      if (!isPresent(item)) return null;
      if (typeof item === 'string') {
        return { id: item, name: null, display: item };
      }
      const id = safeText(item.id || item.cve || item.cwe || '');
      const name = safeText(item.name || item.title || '');
      if (!id && !name) return null;
      return {
        id: id || null,
        name: name || null,
        display: id && name ? `${id} — ${name}` : id || name
      };
    })
    .filter(Boolean);
}

function normalizeFrameworkMappings(mappings, frameworksMeta) {
  if (!isPresent(mappings) || typeof mappings !== 'object') return [];

  const metaById = new Map(
    asArray(frameworksMeta).map((fw) => [fw.id, fw])
  );

  return Object.entries(mappings)
    .map(([frameworkId, controls]) => {
      const meta = metaById.get(frameworkId) || {};
      const controlList = asArray(controls)
        .map((c) => {
          if (!isPresent(c)) return null;
          if (typeof c === 'string') {
            return { id: c, name: null, display: c };
          }
          const id = safeText(c.id || '');
          const name = safeText(c.name || '');
          if (!id && !name) return null;
          return {
            id: id || null,
            name: name || null,
            display: id && name ? `${id} — ${name}` : id || name
          };
        })
        .filter(Boolean);

      if (!controlList.length) return null;

      return {
        id: frameworkId,
        name: safeText(meta.name || frameworkId),
        type: safeText(meta.type || ''),
        mappingBasis: safeText(meta.mappingBasis || ''),
        controls: controlList
      };
    })
    .filter(Boolean);
}

function normalizeFinding(raw, index, frameworksMeta) {
  const r = raw.ragnarok || {};
  const target = raw.target || {};
  const source = raw.source || {};
  const evidence = raw.evidence || {};
  const remediation = raw.remediation || {};
  const assessment = raw.assessment || {};
  const timestamps = raw.timestamps || {};
  const classification = raw.classification || {};
  const metadata = raw.metadata || {};

  const severity = normalizeSeverity(r.severity);
  const host = safeText(target.hostname || target.host || '');
  const url = safeText(target.url || '');
  const safeLink = sanitizeUrl(url);

  const serviceParts = [];
  if (isPresent(target.protocol)) serviceParts.push(String(target.protocol).toUpperCase());
  if (isPresent(target.port)) serviceParts.push(String(target.port));
  const service = serviceParts.length
    ? serviceParts.join(' / ')
    : safeText(target.resource || '');

  const steps = asArray(remediation.steps).map((s) => safeText(s)).filter(Boolean);
  const extractedResults = asArray(evidence.extractedResults)
    .map((s) => safeText(s))
    .filter(Boolean);
  const assessmentMethods = asArray(evidence.assessmentMethod)
    .map((s) => safeText(s))
    .filter(Boolean);
  const references = asArray(remediation.references)
    .map((s) => safeText(s))
    .filter(Boolean);
  const tags = asArray(classification.tags).map((s) => safeText(s)).filter(Boolean);

  const cve = classificationItems(classification.cve);
  const cwe = classificationItems(classification.cwe);
  const owasp = classificationItems(classification.owasp);
  const wasc = classificationItems(classification.wasc);
  const frameworkMappings = normalizeFrameworkMappings(
    classification.frameworkMappings,
    frameworksMeta
  );

  const metaRows = [];
  const pushMeta = (label, value, opts = {}) => {
    if (!isPresent(value) && value !== 0) return;
    metaRows.push({
      label,
      value: safeText(value),
      mono: Boolean(opts.mono),
      href: opts.href || null
    });
  };

  const riskFormatted = formatRiskScore(r.riskScore);
  if (riskFormatted != null) pushMeta('Risk Score', `${riskFormatted} / 10`);
  pushMeta('Severity', severityLabel(severity));
  pushMeta('Status', formatStatus(r.status));
  pushMeta('Confidence', formatStatus(r.confidence));
  pushMeta('Category', humanizeCategory(r.category));
  pushMeta('Host', host, { mono: true });
  pushMeta('IP', target.ipAddress, { mono: true });
  pushMeta('Port', target.port, { mono: true });
  pushMeta('Protocol', target.protocol ? String(target.protocol).toUpperCase() : null, {
    mono: true
  });
  pushMeta('Scheme', target.scheme, { mono: true });
  if (safeLink) {
    pushMeta('URL', url, { mono: true, href: safeLink });
  } else if (isPresent(url)) {
    pushMeta('URL', url, { mono: true });
  }
  pushMeta('Path', target.path, { mono: true });
  pushMeta('Resource', target.resource, { mono: true });
  pushMeta('Finding ID', source.findingId || raw.id, { mono: true });
  pushMeta('Scan ID', source.scanId, { mono: true });
  pushMeta('Source', source.name || source.id);
  pushMeta('First Seen', formatDate(timestamps.firstSeenAt, { includeTime: true }));
  pushMeta('Last Seen', formatDate(timestamps.lastSeenAt, { includeTime: true }));
  pushMeta('Created', formatDate(timestamps.createdAt, { includeTime: true }));
  pushMeta('Updated', formatDate(timestamps.updatedAt, { includeTime: true }));
  pushMeta('Resolved', formatDate(timestamps.resolvedAt, { includeTime: true }));

  const hasEvidence =
    isPresent(evidence.summary) ||
    isPresent(evidence.matcher) ||
    isPresent(evidence.matchedAt) ||
    isPresent(evidence.parameter) ||
    extractedResults.length > 0 ||
    assessmentMethods.length > 0 ||
    asArray(evidence.http).length > 0;

  const hasRemediation =
    isPresent(remediation.solution) ||
    isPresent(r.recommendation) ||
    steps.length > 0 ||
    isPresent(remediation.suggestedOwner) ||
    isPresent(remediation.validation) ||
    isPresent(remediation.priorityRationale);

  const hasClassification =
    cve.length > 0 || cwe.length > 0 || owasp.length > 0 || wasc.length > 0 || tags.length > 0;

  const hasAssessmentNotes =
    isPresent(assessment.findingType) ||
    isPresent(assessment.complianceConclusion) ||
    isPresent(assessment.auditorNote) ||
    isPresent(assessment.managementResponse) ||
    isPresent(assessment.riskAcceptance);

  return {
    id: safeText(raw.id || source.findingId || `finding-${index + 1}`),
    sourceIndex: index,
    number: index + 1,
    title: safeText(r.title || source.findingId || `Finding ${index + 1}`),
    summary: safeText(r.summary || ''),
    description: safeText(r.description || ''),
    impact: safeText(r.impact || ''),
    recommendation: safeText(r.recommendation || ''),
    severity,
    severityLabel: severityLabel(severity),
    status: safeText(r.status || ''),
    statusLabel: formatStatus(r.status),
    confidence: safeText(r.confidence || ''),
    confidenceLabel: formatStatus(r.confidence),
    category: safeText(r.category || ''),
    categoryLabel: humanizeCategory(r.category),
    riskScore: isPresent(r.riskScore) || r.riskScore === 0 ? Number(r.riskScore) : null,
    riskScoreLabel: riskFormatted,
    isDuplicate: Boolean(r.isDuplicate),
    host,
    ipAddress: safeText(target.ipAddress || ''),
    port: isPresent(target.port) ? target.port : null,
    protocol: safeText(target.protocol || ''),
    scheme: safeText(target.scheme || ''),
    url,
    urlHref: safeLink,
    path: safeText(target.path || ''),
    resource: safeText(target.resource || ''),
    service,
    source: {
      id: safeText(source.id || ''),
      name: safeText(source.name || ''),
      type: safeText(source.type || ''),
      provider: safeText(source.provider || ''),
      version: safeText(source.version || ''),
      findingId: safeText(source.findingId || ''),
      scanId: safeText(source.scanId || '')
    },
    evidence: {
      summary: safeText(evidence.summary || ''),
      matcher: safeText(evidence.matcher || ''),
      matchedAt: safeText(evidence.matchedAt || ''),
      parameter: safeText(evidence.parameter || ''),
      extractedResults,
      assessmentMethods,
      http: asArray(evidence.http),
      hasEvidence
    },
    remediation: {
      solution: safeText(remediation.solution || r.recommendation || ''),
      steps,
      owner: safeText(remediation.suggestedOwner || ''),
      validation: safeText(remediation.validation || ''),
      priorityRationale: safeText(remediation.priorityRationale || ''),
      references,
      hasRemediation
    },
    classification: {
      cve,
      cwe,
      owasp,
      wasc,
      tags,
      frameworkMappings,
      hasClassification
    },
    assessment: {
      findingType: safeText(assessment.findingType || ''),
      complianceConclusion: safeText(assessment.complianceConclusion || ''),
      auditorNote: safeText(assessment.auditorNote || ''),
      managementResponse: safeText(assessment.managementResponse || ''),
      riskAcceptance: safeText(assessment.riskAcceptance || ''),
      hasAssessmentNotes
    },
    timestamps: {
      firstSeenAt: timestamps.firstSeenAt || null,
      lastSeenAt: timestamps.lastSeenAt || null,
      createdAt: timestamps.createdAt || null,
      updatedAt: timestamps.updatedAt || null,
      resolvedAt: timestamps.resolvedAt || null
    },
    metadata,
    metaRows,
    isCriticalOrHigh: severity === 'critical' || severity === 'high',
    synthetic: Boolean(metadata.synthetic)
  };
}

function normalizeSubdomains(raw) {
  if (!isPresent(raw) || typeof raw !== 'object') {
    return {
      present: false,
      target: '',
      discovered: 0,
      methods: [],
      hosts: []
    };
  }

  const hosts = asArray(raw.hosts)
    .map((h) => ({
      hostname: safeText(h.hostname || h.host || ''),
      ipAddress: safeText(h.ipAddress || h.ip || ''),
      source: safeText(h.source || '')
    }))
    .filter((h) => h.hostname);

  return {
    present: hosts.length > 0 || isPresent(raw.discovered) || isPresent(raw.target),
    target: safeText(raw.target || ''),
    discovered: isPresent(raw.discovered) ? Number(raw.discovered) : hosts.length,
    methods: asArray(raw.method).map((m) => safeText(m)).filter(Boolean),
    hosts
  };
}

function normalizeDarkWeb(raw) {
  if (!isPresent(raw) || typeof raw !== 'object') {
    return { present: false, exposures: [], summary: null };
  }

  const exposures = asArray(raw.exposures)
    .map((e) => ({
      id: safeText(e.id || ''),
      identity: safeText(e.identity || ''),
      identityKind: safeText(e.identityKind || ''),
      source: safeText(e.source || ''),
      breachedAt: e.breachedAt || null,
      breachedAtLabel: formatShortDate(e.breachedAt) || safeText(e.breachedAt || ''),
      exposed: asArray(e.exposed).map((x) => safeText(x)).filter(Boolean),
      secretKind: safeText(e.secretKind || ''),
      algorithm: safeText(e.algorithm || ''),
      // Preserve redacted secret values exactly as provided; never invent or expand
      secret: isPresent(e.secret) ? safeText(e.secret) : '',
      severity: normalizeSeverity(e.severity),
      severityLabel: severityLabel(e.severity),
      notes: safeText(e.notes || '')
    }))
    .filter((e) => e.identity || e.id || e.source);

  const present =
    Boolean(raw.exposuresFound) ||
    exposures.length > 0 ||
    (raw.summary && (raw.summary.accounts || raw.summary.sources));

  return {
    present,
    monitored: Boolean(raw.monitored),
    query: safeText(raw.query || ''),
    exposuresFound: Boolean(raw.exposuresFound),
    summary: raw.summary
      ? {
          accounts: raw.summary.accounts ?? null,
          sources: raw.summary.sources ?? null,
          plaintext: raw.summary.plaintext ?? null,
          hashed: raw.summary.hashed ?? null
        }
      : null,
    exposures
  };
}

function normalize(raw, options = {}) {
  const frameworksMeta = asArray(raw.frameworks).map((fw) => ({
    id: safeText(fw.id || ''),
    name: safeText(fw.name || fw.id || ''),
    type: safeText(fw.type || ''),
    mappingBasis: safeText(fw.mappingBasis || '')
  }));

  const findings = asArray(raw.findings).map((f, i) =>
    normalizeFinding(f, i, frameworksMeta)
  );

  const summary = raw.summary || {};
  const bySeveritySource = summary.bySeverity || {};
  const computedBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const statusCounts = { open: 0, resolved: 0, other: 0 };

  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(computedBySeverity, f.severity)) {
      computedBySeverity[f.severity] += 1;
    }
    const st = String(f.status || '').toLowerCase();
    if (st === 'open' || st === 'new') statusCounts.open += 1;
    else if (st === 'resolved' || st === 'closed' || st === 'fixed') statusCounts.resolved += 1;
    else statusCounts.other += 1;
  }

  // Prefer explicit summary tallies when present; otherwise use computed values
  const bySeverity = {
    critical: isPresent(bySeveritySource.critical)
      ? Number(bySeveritySource.critical)
      : computedBySeverity.critical,
    high: isPresent(bySeveritySource.high)
      ? Number(bySeveritySource.high)
      : computedBySeverity.high,
    medium: isPresent(bySeveritySource.medium)
      ? Number(bySeveritySource.medium)
      : computedBySeverity.medium,
    low: isPresent(bySeveritySource.low)
      ? Number(bySeveritySource.low)
      : computedBySeverity.low,
    info: isPresent(bySeveritySource.info)
      ? Number(bySeveritySource.info)
      : isPresent(bySeveritySource.informational)
        ? Number(bySeveritySource.informational)
        : computedBySeverity.info
  };

  const totalFindings = isPresent(summary.total)
    ? Number(summary.total)
    : findings.length;

  const openFindings = isPresent(summary.open)
    ? Number(summary.open)
    : statusCounts.open;

  const resolvedFindings = Math.max(0, totalFindings - openFindings);

  const subdomains = normalizeSubdomains(raw.subdomains);
  const darkWeb = normalizeDarkWeb(raw.darkWeb);

  const domainFromCli = safeText(options.domain || '');
  const domain =
    domainFromCli ||
    subdomains.target ||
    darkWeb.query ||
    '';

  const scanIds = [
    ...new Set(findings.map((f) => f.source.scanId).filter(Boolean))
  ];

  const generatedAt = new Date();
  const reportDateCli = options.date ? new Date(options.date) : null;
  const reportDateValid =
    reportDateCli && !Number.isNaN(reportDateCli.getTime()) ? reportDateCli : null;

  // Scan timestamps are absent in this schema sample; do not invent them
  const scanDates = findings
    .flatMap((f) => [
      f.timestamps.firstSeenAt,
      f.timestamps.lastSeenAt,
      f.timestamps.createdAt
    ])
    .filter(isPresent)
    .map((d) => new Date(d))
    .filter((d) => !Number.isNaN(d.getTime()))
    .sort((a, b) => a - b);

  const scanDate = scanDates.length ? scanDates[scanDates.length - 1] : null;

  return {
    metadata: {
      agentName: safeText(raw.agent?.name || 'ragnarok'),
      schemaVersion: safeText(raw.agent?.schemaVersion || ''),
      assessmentType: safeText(raw.agent?.assessmentType || ''),
      assessmentTypeLabel: titleCaseAssessmentType(raw.agent?.assessmentType),
      brand: 'Ragnarøk',
      documentTitle: safeText(options.title || 'External Security Assessment'),
      client: safeText(options.client || ''),
      domain,
      reportDate: reportDateValid || generatedAt,
      reportDateLabel: formatDate(reportDateValid || generatedAt),
      generatedAt,
      generatedAtLabel: formatDate(generatedAt),
      scanDate,
      scanDateLabel: scanDate ? formatDate(scanDate) : null,
      scanId: scanIds[0] || '',
      scanIds,
      confidential: true,
      assessmentBasis: safeText(summary.assessmentBasis || ''),
      summaryNote: safeText(summary.note || ''),
      sourceDerived: isPresent(summary.sourceDerived)
        ? Number(summary.sourceDerived)
        : null,
      syntheticDemo: isPresent(summary.syntheticDemo)
        ? Number(summary.syntheticDemo)
        : null
    },
    summary: {
      total: totalFindings,
      open: openFindings,
      resolved: resolvedFindings,
      bySeverity,
      otherSeverity:
        (bySeverity.medium || 0) + (bySeverity.low || 0) + (bySeverity.info || 0),
      subdomainsDiscovered: isPresent(summary.subdomainsDiscovered)
        ? Number(summary.subdomainsDiscovered)
        : subdomains.discovered,
      darkWebExposures: isPresent(summary.darkWebExposures)
        ? Number(summary.darkWebExposures)
        : darkWeb.exposures.length,
      assessmentBasis: safeText(summary.assessmentBasis || ''),
      note: safeText(summary.note || '')
    },
    frameworks: frameworksMeta,
    findings,
    subdomains,
    darkWeb,
    assets: [],
    sections: {}
  };
}

module.exports = {
  normalize,
  normalizeFinding,
  normalizeSubdomains,
  normalizeDarkWeb
};
