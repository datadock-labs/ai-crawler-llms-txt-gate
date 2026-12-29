import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ConfigError,
  RULES,
  listRules,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'crawl-engine-test-'));
}

describe('Scanner, Config & Policy Engine', () => {
  it('exposes exactly 14 rules (CRAWL-001..CRAWL-014) via RULES and listRules()', () => {
    assert.equal(RULES.length, 14);
    assert.equal(RULES[0].id, 'CRAWL-001');
    assert.equal(RULES[13].id, 'CRAWL-014');
    const secRules = listRules({ family: 'security-txt' });
    assert.equal(secRules.total, 2);
    assert.equal(secRules.externalEgress, false);
  });

  it('scans nested web root with .well-known/, skips binary files and ignored paths', () => {
    const tmp = makeTempDir();
    try {
      fs.mkdirSync(path.join(tmp, '.well-known'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'preview'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, '.well-known', 'agent.json'),
        JSON.stringify({ name: 'Test', url: 'https://example.com/a2a', version: '1.0', capabilities: {} }),
      );
      fs.writeFileSync(
        path.join(tmp, '.well-known', 'tdmrep.json'),
        JSON.stringify([{ location: '/', 'tdm-reservation': 1 }]),
      );
      fs.writeFileSync(path.join(tmp, 'preview', 'robots.txt'), 'User-agent: *\nDisallow: /\n');
      fs.writeFileSync(path.join(tmp, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]));

      const cfg = resolveConfig({ rootDir: tmp, overrides: { ignorePaths: ['preview'] } });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(report.status, 'pass');
      assert.equal(report.counts.total, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('loads .datadock-policy.json and supports custom requiredAiBots, maxLlmsTxtChars, and ruleSeverities', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({
          requiredAiBots: ['GPTBot'],
          maxLlmsTxtChars: 200,
          ruleSeverities: { 'CRAWL-007': 'error' },
        }),
      );
      const cfg = resolveConfig({ rootDir: tmp });
      const rRobots = scanContent('robots.txt', 'User-agent: GPTBot\nDisallow: /\n', cfg);
      assert.equal(rRobots.findings.filter((f) => f.ruleId === 'CRAWL-001').length, 0);

      const rLlms = scanContent('llms.txt', `# Site\n> Summary\n${'x'.repeat(250)}\n`, cfg);
      assert.equal(rLlms.status, 'fail');
      assert.equal(rLlms.findings[0].ruleId, 'CRAWL-007');
      assert.equal(rLlms.findings[0].severity, 'error');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, referenceDate, maxLlmsTxtChars, or missing config', () => {
    assert.throws(() => resolveConfig({ overrides: { failOn: 'bad' } }), ConfigError);
    assert.throws(() => resolveConfig({ overrides: { referenceDate: 'not-a-date' } }), ConfigError);
    assert.throws(() => resolveConfig({ overrides: { maxLlmsTxtChars: 10 } }), ConfigError);
    assert.throws(() => resolveConfig({ configPath: '/does/not/exist.json' }), ConfigError);
  });

  it('produces deterministic SHA-256 summary digest across repeated scans', () => {
    const r1 = scanContent('robots.txt', 'User-agent: *\nDisallow: /\n');
    const r2 = scanContent('robots.txt', 'User-agent: *\nDisallow: /\n');
    assert.match(r1.summarySha256, /^[a-f0-9]{64}$/);
    assert.equal(r1.summarySha256, r2.summarySha256);
  });
});
