#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { loadJsonFile, ensureWritablePath, ReportError } = require('./src/parser');
const { normalize } = require('./src/normalize');
const { aggregate } = require('./src/aggregate');
const { loadBrand } = require('./src/brand');
const { REPORT_KINDS } = require('./src/reports');
const { launchBrowser, renderDocument } = require('./src/render');
const { writeJson } = require('./src/export');

const VALUE_OPTIONS = ['json', 'title', 'client', 'domain', 'date', 'only', 'brand'];

function printUsage() {
  console.log(`
Ragnarøk JSON → PDF report generator

One scan JSON produces three PDFs: Executive Summary, Full Report and Fix Actions.

Usage:
  node generate-report.js <input.json> <output-dir> [options]

Options:
  --only <kinds>    Comma-separated subset: executive, full, fixes (default: all three)
  --brand <path>    Brand config (default: brand/brand.json)
  --json <path>     Also write the normalized report data as JSON
  --title <text>    Override document title (default: report.title from JSON)
  --client <text>   Override client name (default: report.client.name from JSON)
  --domain <text>   Override assessed domain
  --date <ISO|text> Report date override (generation date still recorded)
  --debug           Print full stack traces on failure
  -h, --help        Show help

Examples:
  node generate-report.js ./samples/sample_report.json ./output

  node generate-report.js ./scan.json ./output --only executive,fixes --client "Heimdall Demo"
`.trim());
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const options = { debug: false };
  const positional = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '-h' || arg === '--help') {
      options.help = true;
      continue;
    }
    if (arg === '--debug') {
      options.debug = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (!VALUE_OPTIONS.includes(key)) {
        throw new ReportError(`Unknown option: --${key}`, { code: 'BAD_ARGS' });
      }
      const value = args[i + 1];
      if (!value || value.startsWith('--')) {
        throw new ReportError(`Missing value for --${key}`, { code: 'BAD_ARGS' });
      }
      options[key] = value;
      i += 1;
      continue;
    }
    positional.push(arg);
  }

  return { positional, options };
}

function parseKinds(only) {
  if (!only) return Object.keys(REPORT_KINDS);
  const kinds = only.split(',').map((k) => k.trim().toLowerCase()).filter(Boolean);
  const unknown = kinds.filter((k) => !REPORT_KINDS[k]);
  if (unknown.length) {
    throw new ReportError(
      `Unknown report kind(s): ${unknown.join(', ')}. Use: ${Object.keys(REPORT_KINDS).join(', ')}`,
      { code: 'BAD_ARGS' }
    );
  }
  return [...new Set(kinds)];
}

function fileSlug(value) {
  return String(value || '')
    .normalize('NFKD')
    .replace(/[^\w.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

function outputBaseName(report) {
  const m = report.metadata;
  const date = (m.scanDate || m.reportDate).toISOString().slice(0, 10);
  return [fileSlug(m.client), fileSlug(m.domain), date].filter(Boolean).join('_');
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (parsed.options.help || parsed.positional.length === 0) {
    printUsage();
    process.exit(parsed.options.help ? 0 : 1);
  }

  if (parsed.positional.length < 2) {
    console.error('Error: both <input.json> and <output-dir> are required.\n');
    printUsage();
    process.exit(1);
  }

  const [inputPath, outputArg] = parsed.positional;
  const { options } = parsed;
  let browser;

  try {
    const legacyPdf = outputArg.toLowerCase().endsWith('.pdf');
    let kinds = parseKinds(options.only);
    if (legacyPdf) {
      console.warn(
        'Warning: passing a .pdf path is deprecated. Pass an output directory to get all three reports. Writing the full report only.'
      );
      kinds = ['full'];
    }

    const { data, resolvedPath } = loadJsonFile(inputPath);
    const brand = loadBrand(options.brand);

    const normalized = normalize(data, {
      title: options.title,
      client: options.client,
      domain: options.domain,
      date: options.date
    });
    if (!normalized.findings.length) {
      console.warn('Warning: input contains an empty findings array. The reports will still be generated.');
    }
    const report = aggregate(normalized);

    let outDir = path.resolve(outputArg);
    if (!legacyPdf) {
      fs.mkdirSync(outDir, { recursive: true });
      ensureWritablePath(path.join(outDir, '.probe'));
    } else {
      outDir = path.dirname(outDir);
    }
    const base = outputBaseName(report);

    browser = await launchBrowser();
    for (const kind of kinds) {
      const spec = REPORT_KINDS[kind];
      const vm = spec.build(report, brand);
      const outputPath = legacyPdf
        ? path.resolve(outputArg)
        : path.join(outDir, `${base ? `${base}_` : ''}${spec.suffix}.pdf`);
      const started = Date.now();
      const result = await renderDocument(browser, { template: spec.template, vm, outputPath });
      console.log(
        `PDF written:  ${result.path}  (${((Date.now() - started) / 1000).toFixed(1)}s, ${result.passes} pass${result.passes > 1 ? 'es' : ''})`
      );
    }

    if (options.json) {
      const jsonOut = writeJson(report, options.json);
      console.log(`JSON written: ${jsonOut}`);
    }

    console.log(
      `Source:       ${resolvedPath} (${report.summary.total} findings, schema ${report.metadata.schemaVersion || 'n/a'})`
    );
  } catch (err) {
    if (err instanceof ReportError) {
      console.error(`Error: ${err.message}`);
      if (options.debug) console.error(err.cause || err.stack);
      process.exitCode = 1;
    } else {
      console.error('Error: Unexpected failure while generating the reports.');
      console.error(options.debug ? err : err.message);
      process.exitCode = 1;
    }
  } finally {
    if (browser) await browser.close();
  }
}

main();
