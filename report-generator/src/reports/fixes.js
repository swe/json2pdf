'use strict';

const { baseView, createOutline, SEVERITIES } = require('./common');
const { severityLabel } = require('../helpers');

function buildFixesView(report, brand) {
  const vm = baseView(report, brand, 'fixes', 'Fix Actions');
  const o = createOutline({ numbered: false, tocDepth: 1 });

  const plan = o.add(1, 'Fix Plan by Owner', 'fix-plan');

  vm.severityGroups = [];
  for (const sev of [...SEVERITIES, 'unknown']) {
    const items = vm.weaknesses.filter((w) => w.severity === sev);
    if (!items.length) continue;
    o.group(`${severityLabel(sev)} Severity`, { severity: sev, label: severityLabel(sev) });
    for (const w of items) {
      w.heading = o.add(1, w.title, w.anchor, { severity: sev });
    }
    vm.severityGroups.push({ severity: sev, label: severityLabel(sev), items });
  }

  vm.headings = { plan };
  vm.toc = o.toc;
  vm.bodyStartId = plan.id;
  return vm;
}

module.exports = { buildFixesView };
