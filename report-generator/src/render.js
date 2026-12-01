'use strict';

const fs = require('fs');
const path = require('path');
const nunjucks = require('nunjucks');
const { chromium } = require('playwright');
const { ReportError, ensureWritablePath } = require('./parser');
const { resolveDestinations, stampFooters, pageLabel } = require('./paginate');

const TEMPLATES_DIR = path.join(__dirname, 'templates');
const STYLE_FILES = ['tokens.css', 'base.css', 'components.css', 'reports.css'];
const PAGE_PLACEHOLDER = '00';
const MAX_PASSES = 3;

function createEnv() {
  const env = nunjucks.configure(TEMPLATES_DIR, {
    autoescape: true,
    throwOnUndefined: false,
    trimBlocks: true,
    lstripBlocks: true
  });

  env.addFilter('severityClass', (severity) => {
    const key = String(severity || 'unknown').toLowerCase();
    if (key === 'informational') return 'info';
    return key;
  });

  return env;
}

function fontCss() {
  const fontDir = path.join(__dirname, '..', 'node_modules', '@fontsource', 'inter', 'files');
  if (!fs.existsSync(fontDir)) return '';
  // Embedded as data URIs so setContent() works offline without file:// access
  return [300, 400, 500, 600, 700, 800]
    .map((weight) => {
      const abs = path.join(fontDir, `inter-latin-${weight}-normal.woff2`);
      if (!fs.existsSync(abs)) return '';
      const b64 = fs.readFileSync(abs).toString('base64');
      return `@font-face{font-family:'Inter';font-style:normal;font-display:block;font-weight:${weight};src:url(data:font/woff2;base64,${b64}) format('woff2');}`;
    })
    .join('\n');
}

function brandCss(brand) {
  const c = brand.colors || {};
  const vars = [];
  const map = { primary: '--primary', ink: '--ink', lilac: '--lilac', cobalt: '--cobalt', orange: '--orange', charcoal: '--charcoal' };
  for (const [key, cssVar] of Object.entries(map)) {
    if (c[key]) vars.push(`${cssVar}:${c[key]};`);
  }
  const stops = Array.isArray(c.coverBandStops) && c.coverBandStops.length
    ? c.coverBandStops
    : [c.cobalt || '#393A84', c.primary || '#A655F7'];
  const shade = c.coverBandShade || '#15123F';
  vars.push(
    `--cover-band:linear-gradient(180deg, rgba(0,0,0,0) 0%, ${shade}cc 100%), linear-gradient(90deg, ${stops.join(', ')});`,
    `--cover-band-overlay:linear-gradient(180deg, rgba(0,0,0,0) 0%, ${shade}cc 100%);`
  );
  return `:root{${vars.join('')}}`;
}

let cachedCss = null;
function baseCss() {
  if (!cachedCss) {
    cachedCss = [
      fontCss(),
      ...STYLE_FILES.map((f) => fs.readFileSync(path.join(TEMPLATES_DIR, 'styles', f), 'utf8'))
    ].join('\n');
  }
  return cachedCss;
}

function renderHtml(template, vm, pageLabels = null) {
  const env = createEnv();
  return env.render(template, {
    vm,
    css: `${baseCss()}\n${brandCss(vm.brand)}`,
    pageOf: (id) => (pageLabels && pageLabels.has(id) ? pageLabels.get(id) : PAGE_PLACEHOLDER)
  });
}

async function launchBrowser() {
  try {
    return await chromium.launch({ headless: true, args: ['--disable-dev-shm-usage'] });
  } catch (err) {
    throw new ReportError('Chromium is unavailable. Run: pnpm exec playwright install chromium', {
      cause: err,
      code: 'CHROMIUM_UNAVAILABLE'
    });
  }
}

async function printHtml(browser, html, timeout) {
  const page = await browser.newPage();
  try {
    // Block remote network during render; only inline data is allowed
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith('data:') || url.startsWith('about:') || url.startsWith('blob:')) {
        return route.continue();
      }
      return route.abort();
    });
    await page.setContent(html, { waitUntil: 'load', timeout });
    await page.evaluate(async () => {
      if (document.fonts && document.fonts.ready) await document.fonts.ready;
    });
    return await page.pdf({
      printBackground: true,
      preferCSSPageSize: true,
      displayHeaderFooter: false,
      outline: true,
      tagged: true
    });
  } finally {
    await page.close();
  }
}

function labelsFor(toc, destinations, bodyStart) {
  const labels = new Map();
  for (const e of toc) {
    if (!e.id || !destinations.has(e.id)) continue;
    labels.set(e.id, pageLabel(destinations.get(e.id), bodyStart));
  }
  return labels;
}

function sameLabels(a, b) {
  if (!a || a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

/**
 * Render one document. Documents with a TOC are printed repeatedly until the
 * page numbers written into the TOC match the pages Chromium actually produced.
 */
async function renderDocument(browser, { template, vm, outputPath, timeout = 180000 }) {
  const resolved = ensureWritablePath(outputPath);
  const hasToc = vm.toc && vm.toc.length > 0;

  let labels = null;
  let pdf;
  let bodyStart = 1;
  let passes = 0;

  try {
    for (;;) {
      passes += 1;
      pdf = await printHtml(browser, renderHtml(template, vm, labels), timeout);
      if (!hasToc) break;

      const { destinations } = await resolveDestinations(pdf);
      bodyStart = vm.bodyStartId && destinations.has(vm.bodyStartId)
        ? destinations.get(vm.bodyStartId)
        : 1;
      const next = labelsFor(vm.toc, destinations, bodyStart);
      if (sameLabels(labels, next) || passes >= MAX_PASSES) break;
      labels = next;
    }

    const m = vm.meta;
    const stamped = await stampFooters(pdf, {
      bodyStart,
      footerLabel: vm.brand.footerLabel,
      info: {
        title: `${m.documentTitle} — ${vm.docTitle}${m.client ? ` — ${m.client}` : ''}`,
        author: vm.brand.company,
        subject: [m.assessmentTypeLabel, m.domain].filter(Boolean).join(' · '),
        keywords: ['security assessment', vm.docTitle, m.domain].filter(Boolean)
      }
    });
    fs.writeFileSync(resolved, stamped);
    return { path: resolved, passes };
  } catch (err) {
    if (err instanceof ReportError) throw err;
    throw new ReportError(`PDF render failure: ${err.message}`, {
      cause: err,
      code: 'PDF_RENDER_FAILURE'
    });
  }
}

module.exports = {
  renderHtml,
  renderDocument,
  launchBrowser
};
