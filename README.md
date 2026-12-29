# AI-Crawler (`robots.txt` / `llms.txt` / `TDMRep`) & `.well-known` Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that validates web-edge AI crawler governance, SEO safety, EU DSM Art. 4 TDM reservations, and `.well-known` trust manifests across **`robots.txt`, `llms.txt`, `llms-full.txt`, `sitemap.xml`, `.well-known/security.txt` (RFC 9116), `.well-known/tdmrep.json`, `.well-known/agent.json` (A2A), and HTML `<meta name="robots">`**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`CRAWL-001`..`CRAWL-014`)** protecting SEO, AI-bot rights, LLM manifests, sitemaps, RFC 9116 security disclosures, and A2A agent cards
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: AI-Crawler & .well-known Gate

on:
  pull_request:

jobs:
  crawler-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/ai-crawler-llms-txt-gate@v1
        with:
          path: ./public
          fail-on: error
          sarif-file: crawler-gate.sarif
          csv-file: crawler-gate.csv
          json-file: crawler-gate.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: crawler-gate.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `max-llms-chars` | `100000` | Maximum allowed character length for `llms.txt` before `CRAWL-007`. |
| `reference-date` | `""` | Optional ISO-8601 UTC date for deterministic `security.txt` expiry checks. |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `CRAWL-001,CRAWL-004`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF report path, if requested. |

## Standalone CLI Usage

```bash
# Scan public/ or site/ web root
node bin/cli.mjs scan ./public

# Emit SARIF, CSV, and JSON reports
node bin/cli.mjs scan ./public --sarif crawl.sarif --csv crawl.csv --json-file crawl.json

# Strict mode (fail on warnings) with custom rule exclusions
node bin/cli.mjs scan ./public --strict --disable-rules CRAWL-004

# Machine-readable JSON output to stdout
node bin/cli.mjs scan ./public --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`CRAWL-001`..`CRAWL-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `CRAWL-001` | `robots` | `warning` | `robots.txt` missing explicit AI crawler policy (`GPTBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot`, `CCBot`, `Bytespider`, `Applebot-Extended`). |
| `CRAWL-002` | `robots` | `error` | Accidental production `Disallow: /` blocking all search engines or root `index.html` `noindex`. |
| `CRAWL-003` | `robots` | `error` | Conflicting `Allow`/`Disallow` rules or invalid `robots.txt` syntax (`Sitemap:` non-HTTPS/relative, orphan directive, bad `Crawl-delay:`). |
| `CRAWL-004` | `tdm` | `warning` | Missing or invalid EU Text & Data Mining Reservation (`.well-known/tdmrep.json` / `tdm-reservation`, EU DSM Directive Art. 4). |
| `CRAWL-005` | `llms-txt` | `error` | `llms.txt` spec violation: missing `# H1` title, duplicate `# H1`, or missing `> summary` blockquote. |
| `CRAWL-006` | `llms-txt` | `error` | `llms.txt` / `llms-full.txt` broken relative links, empty link targets, or non-HTTPS external URLs. |
| `CRAWL-007` | `llms-txt` | `warning` | Excessive token bloat in `llms.txt` (`>100,000` characters). |
| `CRAWL-008` | `llms-txt` | `error` | Secret token, API key, or internal/localhost URL leaked in `llms.txt`, `llms-full.txt`, or `robots.txt`. |
| `CRAWL-009` | `sitemap` | `error` | `sitemap.xml` non-HTTPS `<loc>`, invalid `<lastmod>` W3C date, or malformed XML structure. |
| `CRAWL-010` | `sitemap` | `warning` | `sitemap.xml` duplicate `<loc>` URLs or exceeds 50,000-URL Sitemaps protocol limit. |
| `CRAWL-011` | `security-txt` | `error` | RFC 9116 `.well-known/security.txt` missing `Contact:` or `Expires:`, or using non-HTTPS URI. |
| `CRAWL-012` | `security-txt` | `error` | RFC 9116 `.well-known/security.txt` expired/invalid `Expires:` timestamp or validity exceeding 1 year. |
| `CRAWL-013` | `a2a` | `error` | A2A `.well-known/agent.json` missing required fields (`name`, `url`, `version`, `capabilities`) or using non-HTTPS `url`. |
| `CRAWL-014` | `html-meta` | `warning` | Conflicting HTML `<meta name="robots">` directives (`index`+`noindex`, `follow`+`nofollow`) or invalid `tdm-reservation` meta value. |

## Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "maxLlmsTxtChars": 100000,
  "requiredAiBots": [
    "GPTBot",
    "ClaudeBot",
    "Google-Extended",
    "PerplexityBot",
    "CCBot",
    "Bytespider",
    "Applebot-Extended"
  ],
  "disableRules": [],
  "ruleSeverities": {
    "CRAWL-001": "error"
  },
  "ignorePaths": ["staging", "preview"]
}
```

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-ai-crawler-llms-txt-gate.html](https://datadock-labs.github.io/privacy/github-ai-crawler-llms-txt-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
