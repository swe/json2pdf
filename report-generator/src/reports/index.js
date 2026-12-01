'use strict';

const { buildExecutiveView } = require('./executive');
const { buildFullView } = require('./full');
const { buildFixesView } = require('./fixes');

const REPORT_KINDS = {
  executive: { build: buildExecutiveView, template: 'executive.njk', suffix: 'executive-summary' },
  full: { build: buildFullView, template: 'full.njk', suffix: 'full-report' },
  fixes: { build: buildFixesView, template: 'fixes.njk', suffix: 'fix-actions' }
};

module.exports = { REPORT_KINDS };
