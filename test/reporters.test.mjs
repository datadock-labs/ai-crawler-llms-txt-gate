import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

describe('Reporters (SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON, Markdown)', () => {
  it('formatSarif emits valid SARIF 2.1.0 with zero-egress metadata', () => {
    const report = scanContent('robots.txt', 'User-agent: *\nDisallow: /\n');
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.name, 'ai-crawler-llms-txt-gate');
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'CRAWL-002'));
  });

  it('formatCsv emits RFC 4180 CRLF lines and neutralizes CWE-1236 formulas', () => {
    const csv = formatCsv({
      findings: [
        {
          severity: 'error',
          ruleId: 'CRAWL-002',
          family: 'robots',
          file: '=HYPERLINK("x")',
          line: 2,
          message: '+1+1',
          recommendation: '@cmd',
        },
      ],
    });
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes(`"'=HYPERLINK(""x"")"`));
    assert.ok(csv.includes("'+1+1"));
    assert.ok(csv.includes("'@cmd"));
  });

  it('formatJson embeds verifiable SHA-256 integrity envelope', () => {
    const report = scanContent('.well-known/agent.json', '{}');
    const parsed = JSON.parse(formatJson(report));
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.algorithm, 'SHA-256');
    assert.equal(integrity.sha256, expected);
  });

  it('formatMarkdown renders pass/fail summary table with SHA-256 digest', () => {
    const failReport = scanContent('.well-known/agent.json', '{}');
    const md = formatMarkdown(failReport);
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('`CRAWL-013`'));

    const passReport = scanContent(
      '.well-known/agent.json',
      JSON.stringify({ name: 'A', url: 'https://example.com', version: '1.0', capabilities: {} }),
    );
    assert.ok(formatMarkdown(passReport).includes('**PASS**'));
  });
});
