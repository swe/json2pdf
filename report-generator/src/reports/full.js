'use strict';

const { baseView, createOutline } = require('./common');

function buildFullView(report, brand) {
  const vm = baseView(report, brand, 'full', 'Full Report');
  const o = createOutline({ numbered: true, tocDepth: 2 });
  const h = {};

  h.exec = o.add(1, 'Executive Summary', 'sec-exec');
  h.summary = o.add(2, 'Summary', 'sec-summary');
  h.top = o.add(2, 'Top Weaknesses', 'sec-top');
  if (vm.summary.identities.present) {
    h.identities = o.add(2, 'Exposed Identities', 'sec-identities');
  }

  h.findings = o.add(1, 'Findings', 'sec-findings');
  if (report.sections.showScope) h.scope = o.add(2, 'Attack Surface', 'sec-scope');
  h.weaknessSummary = o.add(2, 'Weakness Summary', 'sec-weakness-summary');
  h.weaknessDetails = o.add(2, 'Weakness Details', 'sec-weakness-details');
  for (const w of vm.weaknesses) {
    w.heading = o.add(3, w.title, w.anchor);
  }

  if (report.sections.showCompliance) {
    h.compliance = o.add(1, 'Compliance Relevance', 'sec-compliance');
  }
  if (report.sections.showDarkWeb) {
    h.darkWeb = o.add(1, 'Dark-Web Exposures', 'sec-darkweb');
  }

  h.appendices = o.add(1, 'Appendices', 'sec-appendices');
  if (report.sections.showAppendixAssets) {
    h.assets = o.add(2, 'Assets & Subdomains', 'sec-assets');
  }
  h.methodology = o.add(2, 'Methodology & Disclaimer', 'sec-methodology');

  vm.headings = h;
  vm.toc = o.toc;
  vm.bodyStartId = h.exec.id;
  vm.assetsWithFindings = report.assets.filter((a) => a.findingCount > 0);
  vm.hasFirstSeen = vm.weaknesses.some((w) => w.firstSeenLabel);
  vm.hasType = vm.weaknesses.some((w) => w.typeLabel);
  return vm;
}

module.exports = { buildFullView };
