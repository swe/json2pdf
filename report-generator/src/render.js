'use strict';

const fs = require('fs');
const path = require('path');
const nunjucks = require('nunjucks');
const { chromium } = require('playwright');
const { ReportError, ensureWritablePath } = require('./parser');
const { escapeHtml } = require('./helpers');

function createEnv() {
  const templatesDir = path.join(__dirname, 'templates');
  const env = nunjucks.configure(templatesDir, {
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

  env.addFilter('mono', (value) => {
    if (value === null || value === undefined || value === '') return '';
    return `<span class="mono">${escapeHtml(value)}</span>`;
  });

  return env;
}

function resolveFontCss() {
  const fontDir = path.join(
    __dirname,
    '..',
    'node_modules',
    '@fontsource',
    'inter'
  );

  if (!fs.existsSync(fontDir)) {
    return `
:root {
  --font-sans: "Inter", "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
`;
  }

  return fontsourceToEmbeddedCss(fontDir);
}

function fontsourceToEmbeddedCss(fontDir) {
  // Embed as data URIs so setContent() works offline without file:// CORS issues
  const weights = [
    { file: 'files/inter-latin-400-normal.woff2', weight: 400 },
    { file: 'files/inter-latin-500-normal.woff2', weight: 500 },
    { file: 'files/inter-latin-600-normal.woff2', weight: 600 },
    { file: 'files/inter-latin-700-normal.woff2', weight: 700 }
  ];

  const faces = weights
    .map(({ file, weight }) => {
      const abs = path.join(fontDir, file);
      if (!fs.existsSync(abs)) return '';
      const b64 = fs.readFileSync(abs).toString('base64');
      return `
@font-face {
  font-family: 'Inter';
  font-style: normal;
  font-display: block;
  font-weight: ${weight};
  src: url(data:font/woff2;base64,${b64}) format('woff2');
}`;
    })
    .filter(Boolean)
    .join('\n');

  return `
${faces}
:root {
  --font-sans: "Inter", "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
`;
}

function loadReportCss() {
  const cssPath = path.join(__dirname, 'templates', 'report.css');
  return fs.readFileSync(cssPath, 'utf8');
}

function renderHtml(report) {
  const env = createEnv();
  const css = `${resolveFontCss()}\n${loadReportCss()}`;

  return env.render('report.njk', {
    report,
    css,
    generatedAtIso: report.metadata.generatedAt.toISOString()
  });
}

function writeHtmlDebug(html, htmlPath) {
  const resolved = ensureWritablePath(htmlPath);
  fs.writeFileSync(resolved, html, 'utf8');
  return resolved;
}

function buildHeaderTemplate(report) {
  const brand = escapeHtml(report.metadata.brand || 'Ragnarøk');
  const title = escapeHtml(
    report.metadata.documentTitle || 'External Security Assessment'
  );
  return `
    <div style="width:100%;font-size:7.5pt;color:#64748B;font-family:Inter,Helvetica,Arial,sans-serif;padding:0 14mm;box-sizing:border-box;">
      <div style="display:flex;justify-content:space-between;align-items:flex-end;border-bottom:0.5pt solid #E2E8F0;padding-bottom:4px;width:100%;">
        <span style="font-weight:600;letter-spacing:0.08em;text-transform:uppercase;color:#393A84;">${brand}</span>
        <span style="letter-spacing:0.04em;text-transform:uppercase;">${title}</span>
      </div>
    </div>
  `;
}

function buildFooterTemplate(report) {
  const brand = escapeHtml(report.metadata.brand || 'Ragnarøk');
  const domain = escapeHtml(report.metadata.domain || 'Assessment');
  return `
    <div style="width:100%;font-size:7.5pt;color:#64748B;font-family:Inter,Helvetica,Arial,sans-serif;padding:0 14mm;box-sizing:border-box;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;border-top:0.5pt solid #E2E8F0;padding-top:4px;width:100%;">
        <span>${brand} | <span style="font-family:SFMono-Regular,Menlo,Consolas,monospace;">${domain}</span> | CONFIDENTIAL</span>
        <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
      </div>
    </div>
  `;
}

async function renderPdf(html, outputPath, report, options = {}) {
  const resolved = ensureWritablePath(outputPath);
  let browser;

  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--disable-dev-shm-usage']
    });
  } catch (err) {
    throw new ReportError(
      'Chromium is unavailable. Run: npx playwright install chromium',
      { cause: err, code: 'CHROMIUM_UNAVAILABLE' }
    );
  }

  try {
    const page = await browser.newPage();

    // Block remote network during render; allow data/about only
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (
        url.startsWith('data:') ||
        url.startsWith('about:') ||
        url.startsWith('blob:')
      ) {
        return route.continue();
      }
      // Allow empty document from setContent
      if (url === 'about:blank' || url.startsWith('http://localhost')) {
        return route.continue();
      }
      return route.abort();
    });

    await page.setContent(html, {
      waitUntil: 'load',
      timeout: options.timeout || 180000
    });

    await page.evaluate(async () => {
      if (document.fonts && document.fonts.ready) {
        await document.fonts.ready;
      }
    });

    // Confirm Inter loaded; fall back silently to system stack if not
    await page.waitForTimeout(100);

    await page.pdf({
      path: resolved,
      format: 'A4',
      printBackground: true,
      preferCSSPageSize: false,
      displayHeaderFooter: true,
      headerTemplate: buildHeaderTemplate(report),
      footerTemplate: buildFooterTemplate(report),
      margin: {
        top: '16mm',
        bottom: '16mm',
        left: '14mm',
        right: '14mm'
      },
      // Avoid tagged PDF quirks that can drop text on some Chromium builds
      tagged: false
    });

    return resolved;
  } catch (err) {
    if (err instanceof ReportError) throw err;
    throw new ReportError(`PDF render failure: ${err.message}`, {
      cause: err,
      code: 'PDF_RENDER_FAILURE'
    });
  } finally {
    if (browser) await browser.close();
  }
}

module.exports = {
  renderHtml,
  writeHtmlDebug,
  renderPdf
};
