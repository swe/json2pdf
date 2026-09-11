'use strict';

const {
  isPresent,
  asArray,
  compareFindings,
  severityRank,
  severityLabel,
  maxSeverity,
  percent,
  barWidth,
  padNumber,
  humanizeCategory,
  formatRiskScore
} = require('./helpers');

const CATEGORY_FALLBACK_ACTION = {
  'network-exposure': 'Restrict exposed administrative and network services',
  'vulnerability-management': 'Address publicly correlated vulnerable software',
  'transport-security': 'Harden TLS and transport configuration',
  'web-security': 'Harden HTTP and application security controls',
  'email-security': 'Strengthen email authentication and delivery controls',
  'dns-domain-security': 'Improve DNS and domain security posture',
  authentication: 'Strengthen authentication and access controls',
  'information-exposure': 'Reduce sensitive information exposure',
  'dark-web-exposure': 'Validate and remediate dark-web credential exposures'
};

function emptySeverityCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function severityDistribution(bySeverity) {
  const entries = ['critical', 'high', 'medium', 'low', 'info']
    .map((key) => ({
      key,
      label: severityLabel(key),
      count: bySeverity[key] || 0
    }))
    .filter((e) => e.count > 0);

  const max = entries.reduce((m, e) => Math.max(m, e.count), 0);
  const total = entries.reduce((s, e) => s + e.count, 0);

  return entries.map((e) => ({
    ...e,
    percent: percent(e.count, total),
    barWidth: barWidth(e.count, max)
  }));
}

function buildAssets(report) {
  const byHost = new Map();

  for (const finding of report.findings) {
    const key = finding.host || finding.ipAddress || 'Unknown asset';
    if (!byHost.has(key)) {
      byHost.set(key, {
        hostname: finding.host || key,
        ipAddress: finding.ipAddress || '',
        findings: [],
        severityCounts: emptySeverityCounts(),
        ports: new Set(),
        services: new Set()
      });
    }
    const asset = byHost.get(key);
    asset.findings.push(finding);
    if (Object.prototype.hasOwnProperty.call(asset.severityCounts, finding.severity)) {
      asset.severityCounts[finding.severity] += 1;
    }
    if (isPresent(finding.ipAddress) && !asset.ipAddress) {
      asset.ipAddress = finding.ipAddress;
    }
    if (isPresent(finding.port)) asset.ports.add(String(finding.port));
    if (isPresent(finding.service)) asset.services.add(finding.service);
    else if (isPresent(finding.resource)) asset.services.add(finding.resource);
  }

  // Merge subdomain inventory metadata
  for (const host of report.subdomains.hosts) {
    const key = host.hostname;
    if (!byHost.has(key)) {
      byHost.set(key, {
        hostname: host.hostname,
        ipAddress: host.ipAddress || '',
        findings: [],
        severityCounts: emptySeverityCounts(),
        ports: new Set(),
        services: new Set(),
        discoverySource: host.source || ''
      });
    } else {
      const asset = byHost.get(key);
      if (!asset.ipAddress && host.ipAddress) asset.ipAddress = host.ipAddress;
      asset.discoverySource = host.source || asset.discoverySource || '';
    }
  }

  const assets = [...byHost.values()]
    .map((asset) => {
      const maxSev = maxSeverity(asset.findings.map((f) => f.severity));
      const compactFindings = [...asset.findings]
        .sort(compareFindings)
        .slice(0, 8)
        .map((f) => ({
          severity: f.severity,
          severityLabel: f.severityLabel,
          title: f.title,
          number: f.displayNumber
        }));

      return {
        hostname: asset.hostname,
        ipAddress: asset.ipAddress,
        discoverySource: asset.discoverySource || '',
        findingCount: asset.findings.length,
        severityCounts: asset.severityCounts,
        maxSeverity: maxSev,
        maxSeverityLabel: maxSev ? severityLabel(maxSev) : '—',
        ports: [...asset.ports].sort((a, b) => Number(a) - Number(b)),
        services: [...asset.services],
        compactFindings,
        findings: asset.findings
      };
    })
    .sort((a, b) => {
      if (b.findingCount !== a.findingCount) return b.findingCount - a.findingCount;
      const sev =
        severityRank(a.maxSeverity || 'unknown') -
        severityRank(b.maxSeverity || 'unknown');
      if (sev !== 0) return sev;
      return a.hostname.localeCompare(b.hostname);
    });

  return assets;
}

function buildFrameworkOverview(report) {
  const frameworkMeta = new Map(report.frameworks.map((f) => [f.id, f]));
  const agg = new Map();

  for (const finding of report.findings) {
    for (const fw of finding.classification.frameworkMappings) {
      if (!agg.has(fw.id)) {
        const meta = frameworkMeta.get(fw.id) || fw;
        agg.set(fw.id, {
          id: fw.id,
          name: meta.name || fw.name,
          type: meta.type || '',
          mappingBasis: meta.mappingBasis || '',
          controls: new Map(),
          totalFindings: 0
        });
      }
      const bucket = agg.get(fw.id);
      const seenControls = new Set();

      for (const control of fw.controls) {
        const controlKey = control.id || control.name;
        if (!controlKey || seenControls.has(controlKey)) continue;
        seenControls.add(controlKey);

        if (!bucket.controls.has(controlKey)) {
          bucket.controls.set(controlKey, {
            id: control.id || controlKey,
            name: control.name || '',
            findingIds: new Set(),
            severityCounts: emptySeverityCounts()
          });
        }
        const c = bucket.controls.get(controlKey);
        c.findingIds.add(finding.id);
        if (Object.prototype.hasOwnProperty.call(c.severityCounts, finding.severity)) {
          c.severityCounts[finding.severity] += 1;
        }
      }
    }
  }

  return [...agg.values()]
    .map((fw) => {
      const controls = [...fw.controls.values()]
        .map((c) => ({
          id: c.id,
          name: c.name,
          findingCount: c.findingIds.size,
          severityCounts: c.severityCounts
        }))
        .sort((a, b) => {
          if (b.findingCount !== a.findingCount) return b.findingCount - a.findingCount;
          return String(a.id).localeCompare(String(b.id));
        });

      return {
        id: fw.id,
        name: fw.name,
        type: fw.type,
        mappingBasis: fw.mappingBasis,
        controls,
        totalMappedFindings: new Set(
          controls.flatMap((c) =>
            // recount unique via control finding sets already unique per control
            Array(c.findingCount).fill(0)
          )
        ).size || controls.reduce((s, c) => s + c.findingCount, 0)
      };
    })
    .map((fw) => {
      // Proper unique finding count across controls
      const ids = new Set();
      for (const finding of report.findings) {
        for (const mapping of finding.classification.frameworkMappings) {
          if (mapping.id === fw.id) ids.add(finding.id);
        }
      }
      return { ...fw, totalMappedFindings: ids.size };
    })
    .filter((fw) => fw.controls.length > 0);
}

function remediationPriorityBand(severityCounts) {
  if (severityCounts.critical > 0) return { rank: 0, label: 'Immediate' };
  if (severityCounts.high > 0) return { rank: 1, label: 'High' };
  if (severityCounts.medium > 0) return { rank: 2, label: 'Medium' };
  if (severityCounts.low > 0) return { rank: 3, label: 'Low' };
  return { rank: 4, label: 'Informational' };
}

function buildRemediationPriorities(report) {
  const groups = new Map();

  for (const finding of report.findings) {
    const category = finding.category || 'other';
    if (!groups.has(category)) {
      groups.set(category, {
        category,
        findings: [],
        severityCounts: emptySeverityCounts(),
        owners: new Map()
      });
    }
    const g = groups.get(category);
    g.findings.push(finding);
    if (Object.prototype.hasOwnProperty.call(g.severityCounts, finding.severity)) {
      g.severityCounts[finding.severity] += 1;
    }
    if (finding.remediation.owner) {
      const owner = finding.remediation.owner;
      g.owners.set(owner, (g.owners.get(owner) || 0) + 1);
    }
  }

  const rows = [...groups.values()]
    .map((g) => {
      const band = remediationPriorityBand(g.severityCounts);
      let owner = '';
      if (g.owners.size === 1) {
        owner = [...g.owners.keys()][0];
      } else if (g.owners.size > 1) {
        owner = [...g.owners.entries()].sort((a, b) => b[1] - a[1])[0][0];
      }

      // Prefer an explicit remediation solution from the highest-severity finding
      const top = [...g.findings].sort(compareFindings)[0];
      const action =
        top?.remediation?.solution ||
        top?.recommendation ||
        CATEGORY_FALLBACK_ACTION[g.category] ||
        humanizeCategory(g.category);

      return {
        priority: band.label,
        priorityRank: band.rank,
        action,
        category: g.category,
        categoryLabel: humanizeCategory(g.category),
        owner,
        findingCount: g.findings.length,
        severityCounts: g.severityCounts
      };
    })
    .sort((a, b) => {
      if (a.priorityRank !== b.priorityRank) return a.priorityRank - b.priorityRank;
      return b.findingCount - a.findingCount;
    });

  const hasOwner = rows.some((r) => isPresent(r.owner));
  return { rows, hasOwner };
}

function collectAssessmentMethods(report) {
  const methods = new Set();
  for (const f of report.findings) {
    for (const m of f.evidence.assessmentMethods) methods.add(m);
  }
  for (const m of report.subdomains.methods) methods.add(m);
  if (report.darkWeb.present && report.darkWeb.monitored) {
    methods.add('dark-web-credential-monitoring');
  }
  return [...methods].sort();
}

function methodLabel(method) {
  const map = {
    'tcp-connect': 'TCP connectivity testing',
    'service-fingerprinting': 'Service fingerprinting',
    'tls-handshake': 'TLS handshake analysis',
    'tls-probe': 'TLS configuration probing',
    'http-request': 'HTTP request checks',
    'http-get': 'HTTP GET probing',
    'http-post': 'HTTP POST probing',
    'http-probe': 'HTTP service probing',
    'dns-query': 'DNS query checks',
    'smtp-probe': 'SMTP / email security probing',
    'public-vulnerability-correlation': 'Public vulnerability correlation',
    'bucket-enumeration': 'Cloud storage enumeration',
    'credential-smoke-test': 'Credential exposure smoke testing',
    'certificate-transparency': 'Certificate transparency discovery',
    'dns-enumeration': 'DNS enumeration',
    'http-host-probe': 'HTTP host probing',
    'dark-web-credential-monitoring': 'Dark-web credential monitoring'
  };
  return map[method] || humanizeCategory(method);
}

function buildMethodology(report) {
  const methods = collectAssessmentMethods(report).map((m) => ({
    id: m,
    label: methodLabel(m)
  }));

  return {
    methods,
    assessmentBasis: report.metadata.assessmentBasis || report.summary.assessmentBasis,
    assessmentType: report.metadata.assessmentTypeLabel,
    unauthenticated: true
  };
}

function buildCharts(report) {
  const severity = severityDistribution(report.summary.bySeverity);

  const assetBars = report.assets
    .filter((a) => a.findingCount > 0)
    .slice(0, 10)
    .map((a) => ({
      label: a.hostname,
      count: a.findingCount
    }));
  const assetMax = assetBars.reduce((m, a) => Math.max(m, a.count), 0);
  const findingsByAsset = assetBars.map((a) => ({
    ...a,
    barWidth: barWidth(a.count, assetMax)
  }));

  const categoryMap = new Map();
  for (const f of report.findings) {
    const key = f.category || 'other';
    categoryMap.set(key, (categoryMap.get(key) || 0) + 1);
  }
  const categoryEntries = [...categoryMap.entries()]
    .map(([key, count]) => ({
      key,
      label: humanizeCategory(key),
      count
    }))
    .sort((a, b) => b.count - a.count);
  const catMax = categoryEntries.reduce((m, e) => Math.max(m, e.count), 0);
  const findingsByCategory = categoryEntries.map((e) => ({
    ...e,
    barWidth: barWidth(e.count, catMax)
  }));

  return { severity, findingsByAsset, findingsByCategory };
}

function assignFindingNumbers(findings) {
  const sorted = [...findings].sort(compareFindings);
  sorted.forEach((f, i) => {
    f.displayNumber = i + 1;
    f.displayNumberLabel = padNumber(i + 1, 2);
  });
  return sorted;
}

function aggregate(report) {
  const sortedFindings = assignFindingNumbers(report.findings);
  report.findings = sortedFindings;

  report.assets = buildAssets(report);

  const priorityLimit = Math.min(20, Math.max(10, sortedFindings.length));
  const priorityFindings = sortedFindings.slice(0, Math.min(priorityLimit, sortedFindings.length));

  const frameworkOverview = buildFrameworkOverview(report);
  const remediation = buildRemediationPriorities(report);
  const methodology = buildMethodology(report);
  const charts = buildCharts(report);

  const assetsWithFindings = report.assets.filter((a) => a.findingCount > 0);
  const uniqueIps = [
    ...new Set(
      [
        ...report.assets.map((a) => a.ipAddress),
        ...report.subdomains.hosts.map((h) => h.ipAddress)
      ].filter(Boolean)
    )
  ].sort();

  report.sections = {
    showExecutive: true,
    showScope:
      Boolean(report.metadata.domain) ||
      report.assets.length > 0 ||
      report.subdomains.present,
    showPriority: priorityFindings.length > 0,
    showByAsset: assetsWithFindings.length > 0,
    showDetailed: sortedFindings.length > 0,
    showCompliance: frameworkOverview.length > 0,
    showRemediation: remediation.rows.length > 0,
    showDarkWeb: report.darkWeb.present,
    showAppendixFindings: sortedFindings.length > 0,
    showAppendixAssets:
      report.assets.length > 0 || report.subdomains.hosts.length > 0,
    showMethodology: true
  };

  report.priorityFindings = priorityFindings;
  report.frameworkOverview = frameworkOverview;
  report.remediation = remediation;
  report.methodology = methodology;
  report.charts = charts;
  report.scope = {
    domain: report.metadata.domain,
    subdomainCount: report.summary.subdomainsDiscovered,
    assetCount: report.assets.length,
    assetsWithFindings: assetsWithFindings.length,
    uniqueIps,
    uniqueIpCount: uniqueIps.length,
    ports: [
      ...new Set(report.assets.flatMap((a) => a.ports))
    ].sort((a, b) => Number(a) - Number(b)),
    discoveryMethods: report.subdomains.methods
  };

  report.appendixFindings = sortedFindings.map((f) => ({
    numberLabel: f.displayNumberLabel,
    severity: f.severity,
    severityLabel: f.severityLabel,
    title: f.title,
    host: f.host || '—',
    riskScoreLabel: f.riskScoreLabel != null ? f.riskScoreLabel : '—',
    statusLabel: f.statusLabel || '—'
  }));

  report.appendixAssets = report.assets.map((a) => ({
    hostname: a.hostname,
    ipAddress: a.ipAddress || '—',
    source: a.discoverySource || '—',
    ports: a.ports.length ? a.ports.join(', ') : '—',
    services: a.services.length ? a.services.slice(0, 4).join(', ') : '—',
    findingCount: a.findingCount,
    maxSeverity: a.maxSeverity,
    maxSeverityLabel: a.maxSeverityLabel
  }));

  // KPI helpers for cover / executive
  report.kpis = {
    total: report.summary.total,
    open: report.summary.open,
    resolved: report.summary.resolved,
    critical: report.summary.bySeverity.critical,
    high: report.summary.bySeverity.high,
    medium: report.summary.bySeverity.medium,
    low: report.summary.bySeverity.low,
    info: report.summary.bySeverity.info,
    other: report.summary.otherSeverity,
    subdomains: report.summary.subdomainsDiscovered,
    darkWeb: report.summary.darkWebExposures
  };

  return report;
}

module.exports = {
  aggregate,
  severityDistribution,
  buildAssets,
  buildFrameworkOverview,
  buildRemediationPriorities
};
