import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'crawl-cli-e2e-'));
}

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      code: err.status ?? 2,
      stdout: err.stdout ? err.stdout.toString('utf8') : '',
      stderr: err.stderr ? err.stderr.toString('utf8') : '',
    };
  }
}

describe('CLI & GitHub Action E2E', () => {
  it('CLI rules --json returns all 14 CRAWL rules with exit code 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.code, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'CRAWL-001');
  });

  it('CLI scan exits 1 on violation, writes SARIF/CSV/JSON, respects --disable-rules & --fail-on', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'robots.txt'), 'User-agent: *\nDisallow: /\n');
      const sarifOut = path.join(tmp, 'out.sarif');
      const csvOut = path.join(tmp, 'out.csv');
      const jsonOut = path.join(tmp, 'out.json');

      const failRes = runCli(['scan', tmp, '--sarif', sarifOut, '--csv', csvOut, '--json-file', jsonOut, '--json']);
      assert.equal(failRes.code, 1);
      assert.equal(JSON.parse(failRes.stdout).status, 'fail');
      assert.ok(fs.existsSync(sarifOut));
      assert.ok(fs.existsSync(csvOut));
      assert.ok(fs.existsSync(jsonOut));

      assert.equal(runCli(['scan', tmp, '--disable-rules', 'CRAWL-002']).code, 0);
      assert.equal(runCli(['scan', tmp, '--fail-on', 'none']).code, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI --strict fails on warnings and returns exit 2 on invalid option', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'robots.txt'), 'User-agent: *\nAllow: /\n');
      assert.equal(runCli(['scan', tmp]).code, 0);
      assert.equal(runCli(['scan', tmp, '--strict']).code, 1);
      assert.equal(runCli(['--unknown']).code, 2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('GitHub Action runAction writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and SARIF/CSV/JSON', () => {
    const tmp = makeTempDir();
    try {
      fs.mkdirSync(path.join(tmp, '.well-known'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, '.well-known', 'security.txt'),
        'Contact: mailto:sec@example.com\nExpires: 2024-01-01T00:00:00Z\n',
      );
      const outputFile = path.join(tmp, 'gh-output.txt');
      const summaryFile = path.join(tmp, 'gh-summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_FAIL-ON': 'error',
        'INPUT_REFERENCE-DATE': '2026-12-29T00:00:00Z',
        'INPUT_SARIF-FILE': 'reports/crawl.sarif',
        'INPUT_CSV-FILE': 'reports/crawl.csv',
        'INPUT_JSON-FILE': 'reports/crawl.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'fail');
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'crawl.sarif')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'crawl.csv')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'crawl.json')));
      assert.ok(fs.readFileSync(outputFile, 'utf8').includes('status=fail'));
      assert.ok(fs.readFileSync(summaryFile, 'utf8').includes('CRAWL-012'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
