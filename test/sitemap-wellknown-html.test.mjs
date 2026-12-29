import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('CRAWL-009..014 Sitemap, RFC 9116 security.txt, A2A agent.json & HTML Meta Rules', () => {
  it('CRAWL-009: flags non-HTTPS sitemap URLs, invalid lastmod dates, and malformed XML', () => {
    const badSitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>http://example.com/page1</loc>
    <lastmod>2026-02-30</lastmod>
  </url>
  <url>
    <loc>https://example.com/page2</loc>
    <lastmod>not-a-date</lastmod>
  </url>
</urlset>`;
    const hits = scanContent('sitemap.xml', badSitemap).findings.filter((f) => f.ruleId === 'CRAWL-009');
    assert.equal(hits.length, 3);

    const malformed = '<broken><loc>https://example.com</loc></broken>';
    assert.equal(scanContent('sitemap.xml', malformed).findings.filter((f) => f.ruleId === 'CRAWL-009').length, 1);
  });

  it('CRAWL-009 & CRAWL-010: passes clean HTTPS sitemap with valid W3C lastmod dates', () => {
    const good = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/</loc><lastmod>2026-12-29</lastmod></url>
  <url><loc>https://example.com/docs</loc><lastmod>2026-12-29T12:00:00Z</lastmod></url>
</urlset>`;
    assert.equal(scanContent('sitemap.xml', good).findings.length, 0);
  });

  it('CRAWL-010: flags duplicate <loc> URLs and exceeds maxSitemapUrls limit', () => {
    const dup = `<?xml version="1.0"?>
<urlset>
  <url><loc>https://example.com/a</loc></url>
  <url><loc>https://example.com/a</loc></url>
  <url><loc>https://example.com/b</loc></url>
</urlset>`;
    const report = scanContent('sitemap.xml', dup, { maxSitemapUrls: 2 });
    const hits = report.findings.filter((f) => f.ruleId === 'CRAWL-010');
    assert.equal(hits.length, 2);
  });

  it('CRAWL-011: flags RFC 9116 security.txt missing Contact/Expires or using plaintext http://', () => {
    const missingBoth = '# empty security txt\nPreferred-Languages: en\n';
    assert.equal(
      scanContent('.well-known/security.txt', missingBoth).findings.filter((f) => f.ruleId === 'CRAWL-011').length,
      2,
    );

    const insecure = `
Contact: http://example.com/sec
Policy: http://example.com/policy
Expires: 2027-06-01T00:00:00.000Z
`;
    const report = scanContent('.well-known/security.txt', insecure, { referenceDate: '2026-12-29T00:00:00Z' });
    assert.equal(report.findings.filter((f) => f.ruleId === 'CRAWL-011').length, 2);
  });

  it('CRAWL-012: flags expired security.txt, invalid Expires format, and >1yr expiry warning', () => {
    const expired = 'Contact: mailto:sec@example.com\nExpires: 2025-01-01T00:00:00Z\n';
    const invalid = 'Contact: mailto:sec@example.com\nExpires: tomorrow\n';
    const farFuture = 'Contact: mailto:sec@example.com\nExpires: 2029-12-31T00:00:00Z\n';
    const valid = 'Contact: mailto:sec@example.com\nPolicy: https://example.com/sec\nExpires: 2027-06-29T00:00:00Z\n';

    const ref = { referenceDate: '2026-12-29T00:00:00Z' };
    assert.equal(scanContent('.well-known/security.txt', expired, ref).findings.filter((f) => f.ruleId === 'CRAWL-012' && f.severity === 'error').length, 1);
    assert.equal(scanContent('.well-known/security.txt', invalid, ref).findings.filter((f) => f.ruleId === 'CRAWL-012' && f.severity === 'error').length, 1);
    assert.equal(scanContent('.well-known/security.txt', farFuture, ref).findings.filter((f) => f.ruleId === 'CRAWL-012' && f.severity === 'warning').length, 1);
    assert.equal(scanContent('.well-known/security.txt', valid, ref).findings.length, 0);
  });

  it('CRAWL-011 & CRAWL-012: properly handles PGP-signed security.txt blocks', () => {
    const pgpSigned = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Contact: mailto:security@example.com
Expires: 2027-06-29T00:00:00Z
-----BEGIN PGP SIGNATURE-----
iQIzBAEBCgAdFiEEsyntheticSignatureBlockLine
-----END PGP SIGNATURE-----
`;
    const report = scanContent('.well-known/security.txt', pgpSigned, { referenceDate: '2026-12-29T00:00:00Z' });
    assert.equal(report.findings.length, 0);
  });

  it('CRAWL-013: flags A2A .well-known/agent.json missing required fields, bad JSON, or http:// url', () => {
    const missing = JSON.stringify({ name: 'HelperAgent', url: 'http://agent.example.com' });
    const hits = scanContent('.well-known/agent.json', missing).findings.filter((f) => f.ruleId === 'CRAWL-013');
    assert.equal(hits.length, 2);

    assert.equal(
      scanContent('.well-known/agent.json', '{bad json').findings.filter((f) => f.ruleId === 'CRAWL-013').length,
      1,
    );

    const valid = JSON.stringify({
      name: 'SupportAgent',
      url: 'https://agent.example.com/a2a',
      version: '1.0.0',
      capabilities: { streaming: true },
    });
    assert.equal(scanContent('.well-known/agent.json', valid).findings.length, 0);
  });

  it('CRAWL-002 & CRAWL-014: flags production index.html noindex, conflicting robots meta, and invalid tdm-reservation', () => {
    const html = `<!doctype html>
<html>
<head>
  <meta name="robots" content="index, noindex, follow, nofollow">
  <meta name="tdm-reservation" content="maybe">
</head>
</html>`;
    const report = scanContent('index.html', html);
    assert.ok(report.findings.some((f) => f.ruleId === 'CRAWL-002'));
    assert.equal(report.findings.filter((f) => f.ruleId === 'CRAWL-014').length, 3);
  });

  it('CRAWL-014: passes clean HTML robots and tdm-reservation meta tags', () => {
    const html = `<!doctype html>
<html><head>
  <meta name="robots" content="index, follow">
  <meta name="tdm-reservation" content="1">
</head></html>`;
    assert.equal(scanContent('index.html', html).findings.length, 0);
  });

  it('supports inline datadock-ignore suppression comments in robots.txt', () => {
    const robots = '# datadock-ignore-next-line CRAWL-003\nSitemap: http://legacy.example.com/sitemap.xml\n';
    assert.equal(scanContent('robots.txt', robots).findings.filter((f) => f.ruleId === 'CRAWL-003').length, 0);
  });

  it('CRAWL-009: validates <sitemapindex> files as well as <urlset>', () => {
    const idx = `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc><lastmod>2026-12-29</lastmod></sitemap>
</sitemapindex>`;
    assert.equal(scanContent('sitemap-index.xml', idx).findings.length, 0);
  });

  it('CRAWL-013: recognizes .well-known/agent-card.json alias', () => {
    const card = JSON.stringify({ name: 'CardAgent', url: 'http://insecure.example.com', version: '1.0', capabilities: {} });
    assert.equal(scanContent('.well-known/agent-card.json', card).findings.filter((f) => f.ruleId === 'CRAWL-013').length, 1);
  });
});
