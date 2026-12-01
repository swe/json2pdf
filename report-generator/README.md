# Ragnarøk Report Generator

**JSON → PDF** report generator for [Ragnarøk](https://ragnarok.svalbard.ca/) scanner exports, branded for Svalbard Security.

One scan JSON produces three PDFs:

| Report | File suffix | Audience | Contents |
|--------|-------------|----------|----------|
| Executive Summary | `_executive-summary.pdf` | Leadership | Cover, assessment summary, exposure gauge, severity donut, category bars, top weaknesses, exposed identities, fix plan by owner |
| Full Report | `_full-report.pdf` | Security team | Numbered chapters with table of contents: executive summary, attack surface, weakness summary and details with proof, compliance relevance, dark-web exposures, appendices |
| Fix Actions | `_fix-actions.pdf` | Engineering owners | Table of contents by severity, fix plan by owner, one remediation card per weakness (critical and high on their own page) |

```
scan.json
   ↓
validate / normalize / aggregate
   ↓
per-report view-model (src/reports)
   ↓
Nunjucks templates → HTML (in memory, offline)
   ↓
Chromium print → resolve anchor pages → re-render TOC numbers
   ↓
pdf-lib: footer + page numbers + metadata
   ↓
<output-dir>/*.pdf
```

## Prerequisites

- **Node.js 18+**
- [pnpm](https://pnpm.io) 10+ (`corepack enable` picks up the pinned version)
- Network once for `pnpm install` and the Chromium download

## Install

```bash
cd report-generator
pnpm install
pnpm exec playwright install chromium
```

`postinstall` attempts to install Chromium automatically; run the Playwright command manually if that step was skipped.

## Usage

```bash
node generate-report.js <input.json> <output-dir> [options]
```

```bash
# All three reports
node generate-report.js ./samples/sample_report.json ./output

# Only some of them
node generate-report.js ./scan.json ./output --only executive,fixes

# Overrides and a normalized JSON export
node generate-report.js ./scan.json ./output \
  --client "Acme Corp" --domain acme.example --json ./output/acme.json
```

Files are named `<Client>_<domain>_<YYYY-MM-DD>_<suffix>.pdf`; parts that are missing from the data are omitted.

| Flag | Description |
|------|-------------|
| `--only <kinds>` | Comma-separated subset of `executive`, `full`, `fixes` (default: all three) |
| `--brand <path>` | Brand config (default: `brand/brand.json`) |
| `--json <path>` | Also write the normalized report data (findings + derived aggregates) as JSON |
| `--title <text>` | Document title (default: `report.title`, then "External Security Assessment") |
| `--client <text>` | Client name (default: `report.client.name`) |
| `--domain <text>` | Assessed domain (default: `report.scope.domain`, then derived from findings) |
| `--date <ISO\|text>` | Report date (default: `report.completedAt`, then generation time) |
| `--debug` | Print stack traces on failure |
| `-h`, `--help` | Show help |

CLI overrides always win over values in the JSON.

**Legacy form:** if the second argument ends in `.pdf`, only the full report is written to that path and a deprecation warning is printed.

### Demo scripts

```bash
pnpm run demo:pdf         # all three reports → output/
pnpm run demo:pdf-json    # all three + output/security-assessment.json
pnpm run demo:executive   # executive summary only
```

On the sample dataset (55 findings) a full run takes about 3 seconds: the executive summary is about 0.3 s (4 pages), the full report about 1.4 s (74 pages) and fix actions about 1 s (59 pages).

## Input schema (2.1.0)

Schema 2.0.0 exports still render; every 2.1.0 field is optional. When a field is missing, the related element is hidden or falls back to derived data. The generator never invents values.

### `report` block (new, top level)

```json
"report": {
  "title": "External Security Assessment",
  "assessmentName": "Heimdall External Perimeter Review",
  "client": { "name": "Heimdall Demo" },
  "initiatedBy": "Svalbard Security",
  "startedAt": "2026-11-28T14:02:11Z",
  "completedAt": "2026-11-28T17:46:38Z",
  "durationSeconds": 13467,
  "scope": { "domain": "heimdall.demo", "hostsAssessed": 14 }
}
```

These fields populate the cover and the summary card (started, completed, duration, initiated by, client, domain, hosts assessed).

### `summary` additions

| Field | Values | Notes |
|-------|--------|-------|
| `exposureLevel` | `critical`, `high`, `medium`, `low` | Optional. If absent, the level is derived: **critical** if there are 3+ critical findings or any critical with risk score ≥ 9; **high** if any critical or high; **medium** if any medium; otherwise **low**. The PDF states when the level was derived. |
| `exposureRationale` | string | Optional text shown under the gauge. If absent, a rationale is built from severity counts, highest risk score and top category. |

### Finding additions

| Field | Example | Used for |
|-------|---------|----------|
| `ragnarok.weaknessId` | `RGN-WEB-0021` | Groups findings into weaknesses and labels them in every report. Without it, findings are grouped by title and labelled with the finding ID. |
| `ragnarok.weaknessType` | `vulnerability`, `exposure`, `security-misconfiguration` | Type column in the weakness summary |
| `classification.impactTypes` | `["Credential Exposure", "Information Disclosure"]` | Impact chips in weakness details |
| `remediation.references[]` | `{ "title": "...", "url": "https://..." }` | Clickable references; plain strings are still accepted. CWE, OWASP Top 10 2021 and CVE identifiers in `classification` are linked automatically. |
| `timestamps.firstSeenAt` / `lastSeenAt` | ISO 8601 | First-seen column and weakness facts |
| `evidence.http[]` | see below | Request/response proof blocks |

`evidence.http` entries:

```json
{
  "title": "Configuration file returned without authentication",
  "timestamp": "2026-11-28T15:58:07Z",
  "command": "curl -i https://app.heimdall.demo/.env",
  "request": "GET /.env HTTP/1.1\nHost: app.heimdall.demo\n...",
  "response": "HTTP/1.1 200 OK\n...\nDB_PASSWORD=Qx********\n[... truncated ...]"
}
```

Entries without a request or response are skipped. **Redact secrets, tokens and personal data before export.** The generator prints request and response text exactly as provided; it escapes it but does not redact it.

## Branding

Branding lives outside the code in `brand/`:

```
brand/
├── brand.json                  # names, colours, contacts, footer, confidentiality text
└── assets/
    ├── cover-wave.jpg          # cover art (optimised from cover-wave.png)
    ├── cover-wave.png          # master artwork
    ├── logo-two-line-white.svg # cover logo (on dark band)
    ├── logo-one-line-color.svg # logo on light pages
    ├── logo-two-line-color.svg
    ├── icon.svg
    └── fonts/Inter-Medium.ttf  # footer font embedded by pdf-lib
```

`brand.json` defines:

- the company and product names
- the palette (Lavender Indigo `#A655F7`, Black Pearl `#0F172A`, Pale Lilac, Cobalt, Burning Orange, Charcoal) and the cover band gradient
- asset paths
- the contact list (website, Ragnarøk, email, LinkedIn, X, Instagram)
- `confidentiality`, where `{client}` is replaced with the client name
- `footerLabel`

To use a different brand, point `--brand` at another config. All assets are inlined as data URIs, so the render never touches the network.

## Rendering approach

- **Chromium print** (Playwright `page.pdf`) with CSS `@page` rules. The cover uses `@page :first { margin: 0 }` for a full-bleed design.
- **Table of contents page numbers:**
  - The first pass prints placeholders.
  - pdf-lib reads the named destinations Chromium writes for each heading anchor to find their pages.
  - The HTML is re-rendered with real numbers. This repeats until the numbers stop changing, usually in 2 passes.
- **Footers** are stamped afterwards with pdf-lib:
  - the label is on the left and the page number on the right, in `#475569` (7.6:1 contrast on white)
  - the cover has no footer or page number
  - front matter such as the TOC uses roman numerals, and the body starts at 1
- **PDF bookmarks** are generated from headings (tagged PDF). The document title, author and subject are set in the metadata.
- **Charts** (exposure gauge, severity donut) are inline SVG; category bars are HTML/CSS. No chart library is used.
- Paged.js was evaluated and rejected: it timed out on the ~100-page full report.

## Project structure

```
report-generator/
├── generate-report.js          # CLI entrypoint
├── brand/                      # brand config + assets (see Branding)
├── samples/sample_report.json  # demo export, schema 2.1.0
├── output/                     # generated files (git-ignored)
└── src/
    ├── parser.js               # load + validate JSON
    ├── normalize.js            # internal report model, schema 2.0/2.1 handling
    ├── aggregate.js            # KPIs, assets, frameworks, priorities
    ├── brand.js                # brand config loader (data URIs, URL sanitising)
    ├── charts.js               # SVG gauge + donut, exposure level derivation
    ├── paginate.js             # anchor → page resolution, footers, metadata
    ├── render.js               # Nunjucks env, Chromium print, multi-pass loop
    ├── export.js               # optional JSON export
    ├── helpers.js              # escaping, severity, dates, durations
    ├── reports/
    │   ├── common.js           # weakness grouping and shared view-model pieces
    │   ├── executive.js        # Executive Summary view-model
    │   ├── full.js             # Full Report view-model + numbered outline
    │   ├── fixes.js            # Fix Actions view-model
    │   └── index.js            # report kinds, templates, file suffixes
    └── templates/
        ├── executive.njk  full.njk  fixes.njk
        ├── layouts/base.njk    # document shell + cover
        ├── partials/           # cover, toc, summary, charts, tables, cards…
        └── styles/             # tokens.css, base.css, components.css, reports.css
```

## Design notes

- **Consulting deliverable look:** white pages, a branded cover, restrained colour, and severity colour only where it carries meaning.
- **Data integrity:** no invented CVEs, scores, hosts or compliance failures. Framework mappings are labelled as *relevance*, not audit results. Dark-web secrets are shown exactly as provided, including redaction.
- **Security:** HTML is auto-escaped, URLs are sanitised (http, https and mailto only), and Chromium network requests are aborted during rendering.
- **Dynamic sections:** dark-web exposures, identities, compliance, HTTP proof, first-seen and type columns only appear when the data exists.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `Chromium is unavailable` | Run `pnpm exec playwright install chromium` |
| `Input file not found` | Check the path to your JSON export |
| `Unable to parse JSON` | Validate the file is valid JSON (trailing commas, etc.) |
| `missing required "findings" array` | Export must include a top-level `findings` array |
| `Unknown report kind(s)` | `--only` accepts `executive`, `full`, `fixes` |
| Brand asset not found | Paths in `brand.json` are relative to the brand file |
| Blank/missing fonts in PDF | Confirm `@fontsource/inter` is installed under `node_modules` |

## License

UNLICENSED — internal / product use.
