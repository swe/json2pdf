'use strict';

const { baseView } = require('./common');

function buildExecutiveView(report, brand) {
  const vm = baseView(report, brand, 'executive', 'Executive Summary');
  vm.headings = {
    summary: { id: 'sec-summary', title: 'Summary', level: 1 },
    top: { id: 'sec-top', title: 'Top Weaknesses', level: 1 },
    identities: { id: 'sec-identities', title: 'Exposed Identities', level: 1 },
    plan: { id: 'sec-plan', title: 'Fix Plan by Owner', level: 1 }
  };
  vm.toc = [];
  vm.bodyStartId = null;
  return vm;
}

module.exports = { buildExecutiveView };
