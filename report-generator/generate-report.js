#!/usr/bin/env node
'use strict';

const path = require('path');
const { loadJsonFile, ensureWritablePath, ReportError } = require('./src/parser');
const { normalize } = require('./src/normalize');
const { aggregate } = require('./src/aggregate');
const { renderHtml, writeHtmlDebug, renderPdf } = require('./src/render');

function printUsage() {
  console.log(`
Ragnarøk JSON → PDF report generator

Usage:
  node generate-report.js <input.json> <output.pdf> [options]

Options:
  --html <path>     Also write rendered HTML for debugging
  --title <text>    Override document title
  --client <text>   Client / company name for the cover
  --domain <text>   Assessed domain override
  --date <ISO|text> Report date override (generation date still recorded)
  --debug           Print full stack traces on failure
  -h, --help        Show help

Examples:
  node generate-report.js ./samples/sample_report.json ./output/security-assessment.pdf

  node generate-report.js ./scan.json ./report.pdf \\
    --html ./output/debug-report.html \\
    --client "Heimdall Demo" \\
    --domain heimdall.demo
`.trim());
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const options = {
    html: null,
    title: null,
    client: null,
    domain: null,
    date: null,
    debug: false
  };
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
      const value = args[i + 1];
      if (!value || value.startsWith('--')) {
        throw new ReportError(`Missing value for --${key}`, { code: 'BAD_ARGS' });
      }
      if (!['html', 'title', 'client', 'domain', 'date'].includes(key)) {
        throw new ReportError(`Unknown option: --${key}`, { code: 'BAD_ARGS' });
      }
      options[key] = value;
      i += 1;
      continue;
    }
    positional.push(arg);
  }

  return { positional, options };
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
    console.error('Error: both <input.json> and <output.pdf> are required.\n');
    printUsage();
    process.exit(1);
  }

  const [inputPath, outputPath] = parsed.positional;
  const { options } = parsed;

  try {
    const { data, resolvedPath } = loadJsonFile(inputPath);
    ensureWritablePath(outputPath);

    const normalized = normalize(data, {
      title: options.title,
      client: options.client,
      domain: options.domain,
      date: options.date
    });

    if (!normalized.findings.length) {
      console.warn(
        'Warning: input contains an empty findings array. The report will still be generated.'
      );
    }

    const report = aggregate(normalized);
    const html = renderHtml(report);

    if (options.html) {
      const htmlOut = writeHtmlDebug(html, options.html);
      console.log(`HTML written: ${htmlOut}`);
    }

    const pdfOut = await renderPdf(html, outputPath, report);
    console.log(`PDF written:  ${pdfOut}`);
    console.log(
      `Source:       ${resolvedPath} (${report.summary.total} findings, schema ${report.metadata.schemaVersion || 'n/a'})`
    );
  } catch (err) {
    if (err instanceof ReportError) {
      console.error(`Error: ${err.message}`);
      if (options.debug && err.cause) {
        console.error(err.cause);
      } else if (options.debug && err.stack) {
        console.error(err.stack);
      }
      process.exit(1);
    }

    console.error(`Error: Unexpected failure while generating the report.`);
    console.error(options.debug ? err : err.message);
    process.exit(1);
  }
}

main();
