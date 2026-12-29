# Changelog

All notable changes to `@datadock-labs/ai-crawler-llms-txt-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS web-edge governance scanner implementing 14 deterministic rules (`CRAWL-001`..`CRAWL-014`) across `robots.txt`, `llms.txt`, `llms-full.txt`, `sitemap.xml`, `.well-known/security.txt` (RFC 9116), `.well-known/tdmrep.json` (EU DSM Art. 4), `.well-known/agent.json` (A2A), and HTML `<meta name="robots">` / `<meta name="tdm-reservation">`.
- Explicit AI-bot policy coverage verification (`GPTBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot`, `CCBot`, `Bytespider`, `Applebot-Extended`), accidental `Disallow: /` SEO blackout guard, and conflicting `Allow`/`Disallow` syntax checks.
- `llms.txt` structure (`# H1`, `> summary`), broken relative link checks, 100K-char token bloat guard, and secret/internal URL leak detection.
- `sitemap.xml` HTTPS, W3C `<lastmod>`, duplicate `<loc>`, and 50,000-URL limit checks; RFC 9116 `security.txt` `Contact:`/`Expires:` expiration checks; A2A `agent.json` required field validation.
- Deterministic reporters: SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown table with SHA-256 digest.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
