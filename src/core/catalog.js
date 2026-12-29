export const RULES = Object.freeze([
  {
    id: 'CRAWL-001',
    family: 'robots',
    title: 'Missing explicit AI crawler policy in robots.txt',
    defaultSeverity: 'warning',
    description:
      'robots.txt lacks explicit User-agent policies for major AI training and retrieval crawlers (GPTBot, ClaudeBot, Google-Extended, PerplexityBot, CCBot, Bytespider, Applebot-Extended).',
    recommendation:
      'Declare explicit Allow or Disallow User-agent blocks for each major AI crawler to codify your site training and retrieval posture.',
  },
  {
    id: 'CRAWL-002',
    family: 'robots',
    title: 'Accidental production Disallow: / or root noindex blackout',
    defaultSeverity: 'error',
    description:
      'Production robots.txt sets User-agent: * with Disallow: / (or root index.html sets <meta name="robots" content="noindex">), blocking all search engines from indexing the site.',
    recommendation:
      'Remove wildcard Disallow: / (or noindex on root index.html) in production; scope blocking strictly to staging/preview environments or specific bots.',
  },
  {
    id: 'CRAWL-003',
    family: 'robots',
    title: 'Conflicting Allow/Disallow rules or invalid robots.txt syntax',
    defaultSeverity: 'error',
    description:
      'robots.txt contains contradictory Allow and Disallow rules for the same path in one group, orphan directives before any User-agent, a non-HTTPS or relative Sitemap URL, or invalid Crawl-delay.',
    recommendation:
      'Resolve contradictory path rules within each User-agent group, declare User-agent first, and use absolute https:// Sitemap URLs.',
  },
  {
    id: 'CRAWL-004',
    family: 'tdm',
    title: 'Missing or invalid EU Text & Data Mining Reservation (TDMRep)',
    defaultSeverity: 'warning',
    description:
      'Site lacks an EU DSM Directive Art. 4 Text & Data Mining reservation (.well-known/tdmrep.json or HTML <meta name="tdm-reservation">), or .well-known/tdmrep.json violates the W3C TDMRep schema.',
    recommendation:
      'Publish a valid /.well-known/tdmrep.json array with location and tdm-reservation (0 or 1), or include <meta name="tdm-reservation" content="1"> in HTML.',
  },
  {
    id: 'CRAWL-005',
    family: 'llms-txt',
    title: 'llms.txt specification structure violation',
    defaultSeverity: 'error',
    description:
      'llms.txt omits the required single # H1 title or > summary blockquote required by the llmstxt.org specification.',
    recommendation:
      'Start llms.txt with a single "# Site Name" H1 heading followed by a "> Concise description" blockquote and "## Section" markdown link lists.',
  },
  {
    id: 'CRAWL-006',
    family: 'llms-txt',
    title: 'llms.txt broken relative link or non-HTTPS external URL',
    defaultSeverity: 'error',
    description:
      'llms.txt or llms-full.txt contains a broken relative file link (missing on disk), an empty link target, or an insecure plaintext http:// external URL.',
    recommendation:
      'Fix broken relative paths so every referenced document exists and upgrade external links to https://.',
  },
  {
    id: 'CRAWL-007',
    family: 'llms-txt',
    title: 'Excessive token bloat in llms.txt (>100,000 chars)',
    defaultSeverity: 'warning',
    description:
      'llms.txt exceeds the recommended 100,000-character concise index budget (~25K tokens), degrading LLM context efficiency and retrieval quality.',
    recommendation:
      'Keep llms.txt as a concise curated link index (<100K chars) and move full concatenated documentation into llms-full.txt.',
  },
  {
    id: 'CRAWL-008',
    family: 'llms-txt',
    title: 'Secret, token, or internal/localhost URL leak in crawler manifest',
    defaultSeverity: 'error',
    description:
      'Public crawler manifest (llms.txt, llms-full.txt, or robots.txt) exposes credentials, API keys, bearer tokens, localhost/RFC1918 addresses, or internal/staging URLs.',
    recommendation:
      'Remove all secrets, tokens, localhost URLs, and internal/staging hostnames from public crawler manifests immediately.',
  },
  {
    id: 'CRAWL-009',
    family: 'sitemap',
    title: 'sitemap.xml non-HTTPS URL, invalid lastmod date, or malformed XML',
    defaultSeverity: 'error',
    description:
      'sitemap.xml omits a valid <urlset>/<sitemapindex> root, emits plaintext http:// <loc> URLs, or uses an invalid W3C Datetime <lastmod> value.',
    recommendation:
      'Use valid <urlset>/<sitemapindex> XML with https:// <loc> URLs and valid ISO-8601/W3C <lastmod> dates (YYYY-MM-DD or full timestamp).',
  },
  {
    id: 'CRAWL-010',
    family: 'sitemap',
    title: 'sitemap.xml duplicate <loc> URLs or exceeds 50,000-URL limit',
    defaultSeverity: 'warning',
    description:
      'sitemap.xml lists duplicate <loc> URLs (wasting crawl budget) or exceeds the Sitemaps.org protocol maximum of 50,000 URLs per sitemap file.',
    recommendation:
      'Deduplicate <loc> entries and split sitemaps exceeding 50,000 URLs using a <sitemapindex>.',
  },
  {
    id: 'CRAWL-011',
    family: 'security-txt',
    title: 'RFC 9116 security.txt missing Contact/Expires or using non-HTTPS URI',
    defaultSeverity: 'error',
    description:
      '.well-known/security.txt omits mandatory RFC 9116 Contact: or Expires: fields, or specifies insecure http:// URIs in Contact/Policy/Canonical/Encryption.',
    recommendation:
      'Include at least one Contact: (mailto:/https://) and a valid ISO-8601 Expires: field, using https:// for all web URIs per RFC 9116.',
  },
  {
    id: 'CRAWL-012',
    family: 'security-txt',
    title: 'RFC 9116 security.txt expired or invalid Expires date',
    defaultSeverity: 'error',
    description:
      '.well-known/security.txt has an unparseable or already-expired Expires: timestamp, or sets expiration more than 1 year (>366 days) in the future.',
    recommendation:
      'Renew Expires: to a valid ISO-8601 UTC timestamp (e.g. 2027-06-30T23:59:59.000Z) within 1 year from now.',
  },
  {
    id: 'CRAWL-013',
    family: 'a2a',
    title: 'A2A .well-known/agent.json missing required fields or insecure URL',
    defaultSeverity: 'error',
    description:
      'A2A Agent Card (.well-known/agent.json) contains invalid JSON, omits required fields (name, url, version, capabilities), or specifies a non-HTTPS url.',
    recommendation:
      'Define valid JSON with non-empty name, https:// url, version string, and capabilities object per the A2A Agent Card spec.',
  },
  {
    id: 'CRAWL-014',
    family: 'html-meta',
    title: 'Conflicting HTML <meta name="robots"> or invalid tdm-reservation directive',
    defaultSeverity: 'warning',
    description:
      'HTML page declares contradictory robots directives (both index and noindex, or both follow and nofollow) or an invalid tdm-reservation content value (must be 0 or 1).',
    recommendation:
      'Consolidate to a single consistent <meta name="robots"> tag and set <meta name="tdm-reservation" content="1"> (or "0").',
  },
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));
