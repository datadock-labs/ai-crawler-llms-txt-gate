import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveConfig, runPolicyGate, scanContent, scanDirectory } from '../src/index.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'crawl-rules-test-'));
}

describe('CRAWL-001..008 robots.txt, TDMRep & llms.txt Rules', () => {
  it('CRAWL-001: flags robots.txt missing explicit AI crawler policies', () => {
    const robots = `
User-agent: *
Allow: /
Sitemap: https://example.com/sitemap.xml
`;
    const report = scanContent('robots.txt', robots);
    const hits = report.findings.filter((f) => f.ruleId === 'CRAWL-001');
    assert.equal(hits.length, 1);
    assert.ok(hits[0].message.includes('GPTBot'));
    assert.ok(hits[0].message.includes('ClaudeBot'));
  });

  it('CRAWL-001: passes robots.txt declaring all major AI crawlers', () => {
    const robots = `
User-agent: *
Allow: /

User-agent: GPTBot
User-agent: ClaudeBot
User-agent: Google-Extended
User-agent: PerplexityBot
User-agent: CCBot
User-agent: Bytespider
User-agent: Applebot-Extended
Disallow: /private/

Sitemap: https://example.com/sitemap.xml
`;
    const report = scanContent('robots.txt', robots);
    assert.equal(report.findings.length, 0, JSON.stringify(report.findings, null, 2));
  });

  it('CRAWL-002: flags accidental production Disallow: / on User-agent: * and allows it in staging/', () => {
    const robots = 'User-agent: *\nDisallow: /\n';
    assert.ok(scanContent('robots.txt', robots).findings.some((f) => f.ruleId === 'CRAWL-002'));
    assert.equal(
      scanContent('staging/robots.txt', robots).findings.filter((f) => f.ruleId === 'CRAWL-002').length,
      0,
    );
  });

  it('CRAWL-003: flags conflicting Allow/Disallow, non-HTTPS/relative Sitemap, orphan directive, and bad Crawl-delay', () => {
    const badRobots = `
Disallow: /orphan
User-agent: *
Allow: /docs/
Disallow: /docs/
Crawl-delay: abc
Sitemap: http://example.com/sitemap.xml
Sitemap: /sitemap.xml
`;
    const hits = scanContent('robots.txt', badRobots).findings.filter((f) => f.ruleId === 'CRAWL-003');
    assert.equal(hits.length, 5);
  });

  it('CRAWL-004: flags directory missing .well-known/tdmrep.json and HTML tdm-reservation, passes when valid tdmrep.json exists', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'robots.txt'), 'User-agent: *\nAllow: /\n');
      const cfg = resolveConfig({ rootDir: tmp, overrides: { disableRules: ['CRAWL-001'] } });
      const r1 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.ok(r1.findings.some((f) => f.ruleId === 'CRAWL-004'));

      fs.mkdirSync(path.join(tmp, '.well-known'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, '.well-known', 'tdmrep.json'),
        JSON.stringify([
          { location: '/', 'tdm-reservation': 1, 'tdm-policy': 'https://example.com/tdm-policy.json' },
        ]),
      );
      const r2 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(r2.findings.filter((f) => f.ruleId === 'CRAWL-004').length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CRAWL-004: flags invalid .well-known/tdmrep.json schema (bad reservation value or http policy)', () => {
    const bad = JSON.stringify([
      { location: '/', 'tdm-reservation': 9, 'tdm-policy': 'http://example.com/policy' },
    ]);
    const hits = scanContent('.well-known/tdmrep.json', bad).findings.filter((f) => f.ruleId === 'CRAWL-004');
    assert.equal(hits.length, 2);
  });

  it('CRAWL-005: flags llms.txt missing # H1 title, duplicate H1, or missing > summary blockquote', () => {
    assert.equal(scanContent('llms.txt', 'Just plain text without heading\n').findings.filter((f) => f.ruleId === 'CRAWL-005').length, 2);
    assert.equal(scanContent('llms.txt', '# Title 1\n> Summary\n# Title 2\n').findings.filter((f) => f.ruleId === 'CRAWL-005').length, 1);
    assert.equal(scanContent('llms.txt', '# Clean Title\n> Concise summary.\n## Docs\n- [Guide](https://example.com/docs)\n').findings.length, 0);
  });

  it('CRAWL-006: flags non-HTTPS external link, empty link target, and broken relative links on disk', () => {
    const llms = '# Site\n> Summary\n- [HTTP](http://example.com/doc)\n- [Empty]()\n';
    assert.equal(scanContent('llms.txt', llms).findings.filter((f) => f.ruleId === 'CRAWL-006').length, 2);

    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'exists.md'), '# OK\n');
      fs.writeFileSync(
        path.join(tmp, 'llms.txt'),
        '# Site\n> Summary\n- [Good](./exists.md)\n- [Broken](./missing-page.md)\n',
      );
      const cfg = resolveConfig({ rootDir: tmp, overrides: { disableRules: ['CRAWL-004'] } });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const hits = report.findings.filter((f) => f.ruleId === 'CRAWL-006');
      assert.equal(hits.length, 1);
      assert.ok(hits[0].message.includes('missing-page.md'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CRAWL-007: flags bloated llms.txt > 100K chars while permitting large llms-full.txt', () => {
    const big = `# Site\n> Summary\n${'a'.repeat(100500)}\n`;
    assert.equal(scanContent('llms.txt', big).findings.filter((f) => f.ruleId === 'CRAWL-007').length, 1);
    assert.equal(scanContent('llms-full.txt', big).findings.filter((f) => f.ruleId === 'CRAWL-007').length, 0);
  });

  it('CRAWL-008: flags leaked secrets and localhost/internal URLs in llms.txt and robots.txt', () => {
    const fakeKey = `${['sk', 'live', ''].join('_')}SyntheticTestKey1234567890abcd`;
    const llms = `# Site\n> Summary\n- [Admin](https://admin.corp.internal/panel)\n- [Local](http://localhost:3000/api)\n- Key: ${fakeKey}\n`;
    const hits = scanContent('llms.txt', llms).findings.filter((f) => f.ruleId === 'CRAWL-008');
    assert.equal(hits.length, 3);

    const robotsLeak = 'User-agent: *\nSitemap: https://10.0.1.50/sitemap.xml\n';
    assert.equal(scanContent('robots.txt', robotsLeak).findings.filter((f) => f.ruleId === 'CRAWL-008').length, 1);
  });

  it('CRAWL-004: HTML <meta name="tdm-reservation" content="1"> satisfies directory TDM coverage', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'robots.txt'), 'User-agent: *\nAllow: /\n');
      fs.writeFileSync(
        path.join(tmp, 'index.html'),
        '<!doctype html><html><head><meta name="tdm-reservation" content="1"></head></html>\n',
      );
      const cfg = resolveConfig({ rootDir: tmp, overrides: { disableRules: ['CRAWL-001'] } });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(report.findings.filter((f) => f.ruleId === 'CRAWL-004').length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
