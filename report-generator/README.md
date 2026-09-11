# Ragnarøk Report Generator

Production-ready **JSON → PDF** vulnerability assessment report generator for [Ragnarøk](https://ragnarok) scanner exports (schema v2).

The pipeline validates and normalizes scanner JSON, derives aggregates, renders an offline HTML document with Nunjucks, and prints a selectable-text A4 PDF via Playwright/Chromium.

```
scan.json
   ↓
validate / normalize
   ↓
derive aggregates
   ↓
template rendering
   ↓
report.html
   ↓
Playwright / Chromium
   ↓
report.pdf
```

## Prerequisites

- **Node.js 18+**
- npm 9+ (or compatible)
- Network once for `npm install` and Chromium download

## Install

```bash
cd report-generator
npm install
npx playwright install chromium
```

`postinstall` attempts to install Chromium automatically; run the Playwright command manually if that step was skipped.

## Usage

```bash
node generate-report.js <input.json> <output.pdf> [options]
```

### Example (sample dataset)

```bash
node generate-report.js \
  ./samples/sample_report.json \
  ./output/security-assessment.pdf
```

### With debug HTML

```bash
node generate-report.js \
  ./samples/sample_report.json \
  ./output/security-assessment.pdf \
  --html ./output/debug-report.html
```

### Optional flags

| Flag | Description |
|------|-------------|
| `--html <path>` | Also write rendered HTML for visual debugging |
| `--title <text>` | Override document title (default: External Security Assessment) |
| `--client <text>` | Client / company name on the cover |
| `--domain <text>` | Assessed domain override (otherwise taken from JSON) |
| `--date <ISO\|text>` | Report date override (generation time is still recorded separately) |
| `--debug` | Print stack traces on failure |
| `-h`, `--help` | Show help |

```bash
node generate-report.js ./scan.json ./report.pdf \
  --client "Acme Corp" \
  --domain acme.example \
  --title "External Security Assessment" \
  --html ./output/debug-report.html
```

Or via npm script:

```bash
npm run generate:sample
```

## Project structure

```
report-generator/
├── generate-report.js      # CLI entrypoint
├── package.json
├── README.md
├── samples/
│   └── sample_report.json  # Demo Ragnarøk export
├── output/                 # Generated PDF / HTML
└── src/
    ├── parser.js           # Load + validate JSON
    ├── normalize.js        # Internal report model
    ├── aggregate.js        # KPIs, assets, frameworks, priorities
    ├── render.js           # Nunjucks + Playwright PDF
    ├── helpers.js          # Escaping, severity, dates, sorting
    └── templates/
        ├── report.njk      # Report template
        └── report.css      # Print stylesheet
```

## Design notes

- **White consulting deliverable** — not a dark dashboard printout
- **Data integrity** — no invented CVEs, scores, hosts, or compliance failures
- **Security** — HTML auto-escaped; URLs sanitized; Chromium remote requests aborted at render time
- **Offline fonts** — Inter embedded from `@fontsource/inter` via `file://` URLs
- **Dynamic sections** — dark-web, compliance, CVE rows, etc. appear only when source data exists

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `Chromium is unavailable` | Run `npx playwright install chromium` |
| `Input file not found` | Check the path to your JSON export |
| `Unable to parse JSON` | Validate the file is valid JSON (trailing commas, etc.) |
| `missing required "findings" array` | Export must include a top-level `findings` array |
| `Output path is not writable` | Ensure the output directory exists and is writable |
| Blank/missing fonts in PDF | Confirm `@fontsource/inter` installed under `node_modules` |
| Need to inspect layout | Pass `--html ./output/debug-report.html` and open in a browser |

## Data integrity

The generator only displays values present in the source JSON (plus derived counts, rankings, and groupings). Framework mappings are labeled as **relevance**, not audit failures. Dark-web secrets are shown exactly as provided (including redaction).

## License

UNLICENSED — internal / product use.
