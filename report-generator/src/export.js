'use strict';

const fs = require('fs');
const { ensureWritablePath } = require('./parser');

/**
 * Build the machine-readable export of a report: normalized findings plus
 * derived aggregates. Presentation-only data (charts, section flags, appendix
 * tables, duplicated finding copies) is intentionally left out.
 */
function buildJsonExport(report) {
  const assets = report.assets.map(({ findings, compactFindings, ...asset }) => ({
    ...asset,
    findingIds: findings.map((f) => f.id)
  }));

  return {
    metadata: report.metadata,
    summary: report.summary,
    kpis: report.kpis,
    scope: report.scope,
    frameworks: report.frameworks,
    findings: report.findings,
    assets,
    subdomains: report.subdomains,
    darkWeb: report.darkWeb,
    frameworkOverview: report.frameworkOverview,
    remediation: report.remediation,
    methodology: report.methodology
  };
}

function writeJson(report, jsonPath) {
  const resolved = ensureWritablePath(jsonPath);
  fs.writeFileSync(resolved, `${JSON.stringify(buildJsonExport(report), null, 2)}\n`, 'utf8');
  return resolved;
}

module.exports = { buildJsonExport, writeJson };
