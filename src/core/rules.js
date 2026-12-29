import fs from 'node:fs';
import path from 'node:path';
import { RULE_MAP } from './catalog.js';
import { createFinding, isSuppressedAtLine, toPosixPath } from './utils.js';

// Built dynamically so source stays push-protection safe
const LEAK_PATTERNS = [
  { label: 'Stripe live key', re: new RegExp(`\\b${['sk', 'live', ''].join('_')}[A-Za-z0-9]{16,}\\b`) },
  { label: 'GitHub PAT', re: new RegExp(`\\b${['ghp', ''].join('_')}[A-Za-z0-9]{20,}\\b`) },
  { label: 'AWS Access Key', re: new RegExp(`\\b${['AK', 'IA'].join('')}[0-9A-Z]{16}\\b`) },
  { label: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}/ },
  { label: 'URL credential/key param', re: /[?&](?:api_?key|token|secret|password|access_token)=[^&\s]{6,}/i },
  { label: 'localhost/loopback URL', re: /\bhttps?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?(?:\/|\b)/i },
  { label: 'RFC1918 private IP URL', re: /\bhttps?:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?/i },
  { label: 'internal/staging domain', re: /\bhttps?:\/\/[a-z0-9.-]+\.(?:internal|local|corp|lan|intranet)\b/i },
];

const KNOWN_ROBOTS_DIRECTIVES = new Set([
  'user-agent',
  'allow',
  'disallow',
  'sitemap',
  'crawl-delay',
  'host',
  'clean-param',
  'content-signal',
  'content-usage',
]);

function isNonProdPath(relPath) {
  const p = toPosixPath(relPath).toLowerCase();
  return /(?:^|\/)(?:staging|preview|dev|development|sandbox|local|qa)\b/.test(p);
}

function pushFinding(findings, lines, ruleId, relPath, line, message, evidence, extra = {}) {
  if (isSuppressedAtLine(lines, line, ruleId)) return;
  const rule = RULE_MAP.get(ruleId);
  if (!rule) return;
  findings.push(
    createFinding(rule, {
      file: relPath,
      line,
      message,
      evidence,
      ...extra,
    }),
  );
}

// CRAWL-001, CRAWL-002, CRAWL-003, CRAWL-008 for robots.txt
function scanRobotsTxt(relPath, content, lines, config, findings) {
  const requiredBots = (config.requiredAiBots || []).map((b) => String(b));
  const declaredAgents = new Set();

  let currentAgents = [];
  let sawAnyAgent = false;
  let inGroupRules = false;
  let groupAllows = new Map();
  let groupDisallows = new Map();

  const flushGroup = () => {
    if (currentAgents.length === 0) return;

    // CRAWL-002: Accidental Disallow: / on User-agent: * in production
    if (
      !isNonProdPath(relPath) &&
      currentAgents.some((a) => a === '*') &&
      groupDisallows.has('/') &&
      groupAllows.size === 0
    ) {
      const lineNo = groupDisallows.get('/');
      pushFinding(
        findings,
        lines,
        'CRAWL-002',
        relPath,
        lineNo,
        'Production robots.txt sets "User-agent: *" with "Disallow: /", blocking all search engine indexing.',
        lines[lineNo - 1]?.trim() || 'Disallow: /',
      );
    }

    // CRAWL-003: Contradictory Allow & Disallow for identical path in same group
    for (const [rulePath, disallowLine] of groupDisallows.entries()) {
      if (groupAllows.has(rulePath)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-003',
          relPath,
          disallowLine,
          `Conflicting Allow and Disallow rules for identical path '${rulePath}' under User-agent [${currentAgents.join(', ')}].`,
          lines[disallowLine - 1]?.trim() || '',
        );
      }
    }

    currentAgents = [];
    groupAllows = new Map();
    groupDisallows = new Map();
    inGroupRules = false;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const noComment = raw.replace(/#.*$/, '').trim();
    if (!noComment) continue;

    // CRAWL-008: check leaks in robots.txt (secrets/tokens/localhost)
    for (const leak of LEAK_PATTERNS) {
      if (leak.re.test(noComment)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-008',
          relPath,
          i + 1,
          `Potential ${leak.label} leaked inside robots.txt.`,
          '[REDACTED OR INTERNAL URL]',
        );
        break;
      }
    }

    const colon = noComment.indexOf(':');
    if (colon === -1) {
      pushFinding(
        findings,
        lines,
        'CRAWL-003',
        relPath,
        i + 1,
        `Malformed robots.txt line without 'Directive: value' syntax.`,
        noComment,
      );
      continue;
    }

    const key = noComment.slice(0, colon).trim().toLowerCase();
    const val = noComment.slice(colon + 1).trim();

    if (!KNOWN_ROBOTS_DIRECTIVES.has(key)) {
      pushFinding(
        findings,
        lines,
        'CRAWL-003',
        relPath,
        i + 1,
        `Unknown or invalid robots.txt directive '${noComment.slice(0, colon).trim()}'.`,
        noComment,
      );
      continue;
    }

    if (key === 'sitemap') {
      if (!/^https:\/\/[^\s]+$/i.test(val)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-003',
          relPath,
          i + 1,
          `Sitemap directive must be an absolute https:// URL (found '${val}').`,
          noComment,
        );
      }
      continue;
    }

    if (key === 'user-agent') {
      if (inGroupRules) flushGroup();
      if (!val) {
        pushFinding(
          findings,
          lines,
          'CRAWL-003',
          relPath,
          i + 1,
          'Empty User-agent directive in robots.txt.',
          noComment,
        );
      } else {
        sawAnyAgent = true;
        currentAgents.push(val);
        declaredAgents.add(val.toLowerCase());
      }
      continue;
    }

    if (!sawAnyAgent && (key === 'allow' || key === 'disallow' || key === 'crawl-delay')) {
      pushFinding(
        findings,
        lines,
        'CRAWL-003',
        relPath,
        i + 1,
        `Directive '${key}' appears before any User-agent declaration.`,
        noComment,
      );
      continue;
    }

    inGroupRules = true;
    if (key === 'allow') {
      if (val) groupAllows.set(val, i + 1);
    } else if (key === 'disallow') {
      if (val) groupDisallows.set(val, i + 1);
    } else if (key === 'crawl-delay') {
      const num = Number(val);
      if (!val || Number.isNaN(num) || num < 0) {
        pushFinding(
          findings,
          lines,
          'CRAWL-003',
          relPath,
          i + 1,
          `Invalid Crawl-delay value '${val}'; expected a non-negative number.`,
          noComment,
        );
      }
    }
  }

  flushGroup();

  // CRAWL-001: Missing explicit AI crawler policy
  if (requiredBots.length > 0) {
    const missingBots = requiredBots.filter((bot) => !declaredAgents.has(bot.toLowerCase()));
    if (missingBots.length > 0) {
      pushFinding(
        findings,
        lines,
        'CRAWL-001',
        relPath,
        1,
        `robots.txt omits explicit AI crawler User-agent policies for: ${missingBots.join(', ')}.`,
        `Missing ${missingBots.length}/${requiredBots.length} AI bot directives`,
      );
    }
  }
}

// CRAWL-005, CRAWL-006, CRAWL-007, CRAWL-008 for llms.txt & llms-full.txt
function scanLlmsTxt(relPath, content, lines, kind, config, context, findings) {
  const isFull = kind === 'llms-full-txt';

  // CRAWL-005: H1 and blockquote summary checks
  let h1Count = 0;
  let firstH1Line = -1;
  let hasBlockquote = false;
  let inCodeFence = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      inCodeFence = !inCodeFence;
      continue;
    }
    if (inCodeFence) continue;
    if (/^#\s+\S/.test(line)) {
      h1Count += 1;
      if (firstH1Line === -1) firstH1Line = i + 1;
    } else if (/^>\s+\S/.test(line)) {
      hasBlockquote = true;
    }
  }

  if (h1Count === 0) {
    pushFinding(
      findings,
      lines,
      'CRAWL-005',
      relPath,
      1,
      `${isFull ? 'llms-full.txt' : 'llms.txt'} is missing the mandatory top-level "# Title" H1 heading.`,
      lines[0]?.trim() || '(empty)',
    );
  } else if (!isFull && h1Count > 1) {
    pushFinding(
      findings,
      lines,
      'CRAWL-005',
      relPath,
      firstH1Line,
      `llms.txt defines ${h1Count} H1 headings; the llmstxt.org spec permits exactly one "# Title" H1.`,
      `Found ${h1Count} H1 headings`,
    );
  }

  if (!hasBlockquote) {
    pushFinding(
      findings,
      lines,
      'CRAWL-005',
      relPath,
      firstH1Line > 0 ? firstH1Line : 1,
      `${isFull ? 'llms-full.txt' : 'llms.txt'} is missing the mandatory "> Summary" blockquote description.`,
      lines[0]?.trim() || '(missing blockquote)',
    );
  }

  // CRAWL-007: Excessive token bloat in llms.txt (> maxLlmsTxtChars)
  const maxChars = Number(config.maxLlmsTxtChars) || 100000;
  if (!isFull && content.length > maxChars) {
    pushFinding(
      findings,
      lines,
      'CRAWL-007',
      relPath,
      1,
      `llms.txt size (${content.length} chars) exceeds the ${maxChars}-char concise index budget; split full content into llms-full.txt.`,
      `length=${content.length} > ${maxChars}`,
    );
  }

  // CRAWL-006 (links) & CRAWL-008 (secret/internal URL leaks)
  const linkRe = /\[([^\]]*)\]\(([^)]*)\)/g;
  const knownFiles = context.allRelPathsSet || null;
  const rootDir = context.rootDir || '';
  const relDir = path.posix.dirname(toPosixPath(relPath));

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    // CRAWL-008 leaks
    for (const leak of LEAK_PATTERNS) {
      if (leak.re.test(line)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-008',
          relPath,
          i + 1,
          `Potential ${leak.label} leaked in ${isFull ? 'llms-full.txt' : 'llms.txt'}.`,
          '[REDACTED OR INTERNAL URL]',
        );
        break;
      }
    }

    // CRAWL-006 links
    for (const m of line.matchAll(linkRe)) {
      const targetRaw = (m[2] || '').trim().split(/\s+/)[0];
      if (!targetRaw) {
        pushFinding(
          findings,
          lines,
          'CRAWL-006',
          relPath,
          i + 1,
          `Empty markdown link target for '[${m[1]}]()'.`,
          m[0],
        );
        continue;
      }
      if (targetRaw.startsWith('#') || targetRaw.startsWith('mailto:')) continue;

      if (/^http:\/\//i.test(targetRaw)) {
        // Avoid double-flagging if localhost/internal already flagged by CRAWL-008? Still valid CRAWL-006!
        pushFinding(
          findings,
          lines,
          'CRAWL-006',
          relPath,
          i + 1,
          `Non-HTTPS plaintext external link '${targetRaw}' in ${isFull ? 'llms-full.txt' : 'llms.txt'}.`,
          m[0],
        );
        continue;
      }

      if (/^https:\/\//i.test(targetRaw)) continue;

      // Relative path check when scanning a directory on disk
      if (context.isDirectoryScan && rootDir) {
        const cleanTarget = targetRaw.split('#')[0].split('?')[0];
        if (!cleanTarget) continue;
        const candidateRel = cleanTarget.startsWith('/')
          ? cleanTarget.replace(/^\/+/, '')
          : path.posix.normalize(relDir === '.' ? cleanTarget : `${relDir}/${cleanTarget}`);

        const existsInSet = knownFiles && knownFiles.has(candidateRel);
        const absCandidate = path.resolve(rootDir, candidateRel);
        const existsOnDisk =
          existsInSet ||
          fs.existsSync(absCandidate) ||
          fs.existsSync(path.join(absCandidate, 'index.html'));

        if (!existsOnDisk) {
          pushFinding(
            findings,
            lines,
            'CRAWL-006',
            relPath,
            i + 1,
            `Broken relative link '${targetRaw}' in ${isFull ? 'llms-full.txt' : 'llms.txt'} (target '${candidateRel}' not found).`,
            m[0],
          );
        }
      }
    }
  }
}

function isValidW3cDatetime(value) {
  const s = String(value || '').trim();
  const m = s.match(
    /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?)?)?$/,
  );
  if (!m) return false;
  const year = Number(m[1]);
  const month = m[2] ? Number(m[2]) : 1;
  const day = m[3] ? Number(m[3]) : 1;
  const hour = m[4] ? Number(m[4]) : 0;
  const min = m[5] ? Number(m[5]) : 0;
  const sec = m[6] ? Number(m[6]) : 0;

  if (month < 1 || month > 12) return false;
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) return false;
  if (hour > 23 || min > 59 || sec > 59) return false;
  return true;
}

// CRAWL-009 & CRAWL-010 for sitemap.xml
function scanSitemapXml(relPath, content, lines, config, findings) {
  const hasRoot = /<(?:urlset|sitemapindex)\b[^>]*>/i.test(content);
  const hasClose = /<\/(?:urlset|sitemapindex)>/i.test(content);
  if (!hasRoot || !hasClose) {
    pushFinding(
      findings,
      lines,
      'CRAWL-009',
      relPath,
      1,
      'Malformed sitemap XML: missing opening or closing <urlset> / <sitemapindex> root element.',
      lines[0]?.trim() || '',
    );
    return;
  }

  const seenLocs = new Map();
  let urlCount = 0;

  const lineOffset = (idx) => {
    let ln = 1;
    for (let k = 0; k < idx; k += 1) {
      if (content.charCodeAt(k) === 10) ln += 1;
    }
    return ln;
  };

  for (const m of content.matchAll(/<loc>\s*([^<]*?)\s*<\/loc>/gi)) {
    urlCount += 1;
    const loc = m[1].trim();
    const ln = lineOffset(m.index);

    if (!/^https:\/\/[^\s]+$/i.test(loc)) {
      pushFinding(
        findings,
        lines,
        'CRAWL-009',
        relPath,
        ln,
        `Sitemap <loc> must be an absolute https:// URL (found '${loc}').`,
        m[0],
      );
    }

    if (seenLocs.has(loc)) {
      pushFinding(
        findings,
        lines,
        'CRAWL-010',
        relPath,
        ln,
        `Duplicate <loc> URL '${loc}' in sitemap (first seen on line ${seenLocs.get(loc)}).`,
        m[0],
      );
    } else if (loc) {
      seenLocs.set(loc, ln);
    }
  }

  for (const m of content.matchAll(/<lastmod>\s*([^<]*?)\s*<\/lastmod>/gi)) {
    const rawDate = m[1].trim();
    const ln = lineOffset(m.index);
    if (!isValidW3cDatetime(rawDate)) {
      pushFinding(
        findings,
        lines,
        'CRAWL-009',
        relPath,
        ln,
        `Invalid W3C Datetime in sitemap <lastmod>: '${rawDate}'.`,
        m[0],
      );
    }
  }

  const maxUrls = Number(config.maxSitemapUrls) || 50000;
  if (urlCount > maxUrls) {
    pushFinding(
      findings,
      lines,
      'CRAWL-010',
      relPath,
      1,
      `Sitemap contains ${urlCount} <loc> URLs, exceeding the ${maxUrls}-URL Sitemaps protocol limit.`,
      `urlCount=${urlCount} > ${maxUrls}`,
    );
  }
}

// CRAWL-011 & CRAWL-012 for RFC 9116 .well-known/security.txt
function scanSecurityTxt(relPath, content, lines, config, findings) {
  let hasContact = false;
  let expiresLine = -1;
  let expiresValue = '';
  let inPgpSig = false;

  const httpsUriFields = new Set(['policy', 'canonical', 'encryption', 'acknowledgments', 'hiring']);

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    if (raw.startsWith('-----BEGIN PGP SIGNED MESSAGE-----')) continue;
    if (raw.startsWith('Hash:')) continue;
    if (raw.startsWith('-----BEGIN PGP SIGNATURE-----')) {
      inPgpSig = true;
      continue;
    }
    if (raw.startsWith('-----END PGP SIGNATURE-----')) {
      inPgpSig = false;
      continue;
    }
    if (inPgpSig) continue;

    const colon = raw.indexOf(':');
    if (colon === -1) continue;

    const field = raw.slice(0, colon).trim().toLowerCase();
    const value = raw.slice(colon + 1).trim();

    if (field === 'contact') {
      hasContact = true;
      if (/^http:\/\//i.test(value)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-011',
          relPath,
          i + 1,
          `RFC 9116 Contact URI uses plaintext http:// instead of https:// or mailto: ('${value}').`,
          raw,
        );
      } else if (!/^(?:https:\/\/|mailto:|tel:)/i.test(value)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-011',
          relPath,
          i + 1,
          `RFC 9116 Contact field must use a valid URI scheme (mailto:, https://, or tel:); found '${value}'.`,
          raw,
        );
      }
    } else if (field === 'expires') {
      expiresLine = i + 1;
      expiresValue = value;
    } else if (httpsUriFields.has(field)) {
      if (/^http:\/\//i.test(value)) {
        pushFinding(
          findings,
          lines,
          'CRAWL-011',
          relPath,
          i + 1,
          `RFC 9116 ${raw.slice(0, colon).trim()} field uses insecure http:// instead of https:// ('${value}').`,
          raw,
        );
      }
    }
  }

  if (!hasContact) {
    pushFinding(
      findings,
      lines,
      'CRAWL-011',
      relPath,
      1,
      'RFC 9116 security.txt is missing mandatory "Contact:" field.',
      relPath,
    );
  }

  if (expiresLine === -1 || !expiresValue) {
    pushFinding(
      findings,
      lines,
      'CRAWL-011',
      relPath,
      1,
      'RFC 9116 security.txt is missing mandatory "Expires:" field.',
      relPath,
    );
    return;
  }

  // CRAWL-012: Validate Expires timestamp against referenceDate (or now)
  const expMs = Date.parse(expiresValue);
  if (Number.isNaN(expMs) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(expiresValue)) {
    pushFinding(
      findings,
      lines,
      'CRAWL-012',
      relPath,
      expiresLine,
      `RFC 9116 security.txt Expires timestamp is not a valid ISO-8601 datetime ('${expiresValue}').`,
      lines[expiresLine - 1]?.trim() || expiresValue,
    );
    return;
  }

  const refMs = config.referenceDate ? Date.parse(config.referenceDate) : Date.now();
  if (expMs <= refMs) {
    pushFinding(
      findings,
      lines,
      'CRAWL-012',
      relPath,
      expiresLine,
      `RFC 9116 security.txt has expired (Expires: ${expiresValue}).`,
      lines[expiresLine - 1]?.trim() || expiresValue,
    );
  } else {
    const daysAhead = (expMs - refMs) / (1000 * 60 * 60 * 24);
    if (daysAhead > 366) {
      pushFinding(
        findings,
        lines,
        'CRAWL-012',
        relPath,
        expiresLine,
        `RFC 9116 security.txt Expires date is ${Math.round(daysAhead)} days in the future (RFC 9116 recommends <= 365 days).`,
        lines[expiresLine - 1]?.trim() || expiresValue,
        { severity: 'warning' },
      );
    }
  }
}

// CRAWL-004 for .well-known/tdmrep.json schema validation
function scanTdmRepJson(relPath, content, lines, findings) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    pushFinding(
      findings,
      lines,
      'CRAWL-004',
      relPath,
      1,
      `Invalid JSON in .well-known/tdmrep.json: ${err.message}`,
      lines[0]?.trim() || '',
      { severity: 'error' },
    );
    return;
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    pushFinding(
      findings,
      lines,
      'CRAWL-004',
      relPath,
      1,
      'W3C TDMRep .well-known/tdmrep.json must be a non-empty JSON array of reservation rule objects.',
      relPath,
      { severity: 'error' },
    );
    return;
  }

  for (let idx = 0; idx < parsed.length; idx += 1) {
    const entry = parsed[idx];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      pushFinding(
        findings,
        lines,
        'CRAWL-004',
        relPath,
        1,
        `TDMRep rule at index ${idx} must be an object with 'location' and 'tdm-reservation'.`,
        JSON.stringify(entry),
        { severity: 'error' },
      );
      continue;
    }

    if (typeof entry.location !== 'string' || !entry.location.trim()) {
      pushFinding(
        findings,
        lines,
        'CRAWL-004',
        relPath,
        1,
        `TDMRep rule at index ${idx} is missing a valid 'location' pattern string.`,
        JSON.stringify(entry),
        { severity: 'error' },
      );
    }

    const resVal = entry['tdm-reservation'];
    if (resVal !== 0 && resVal !== 1 && resVal !== '0' && resVal !== '1') {
      pushFinding(
        findings,
        lines,
        'CRAWL-004',
        relPath,
        1,
        `TDMRep rule at index ${idx} has invalid 'tdm-reservation' value '${resVal}'; expected 0 or 1.`,
        JSON.stringify(entry),
        { severity: 'error' },
      );
    }

    if (entry['tdm-policy'] !== undefined) {
      if (typeof entry['tdm-policy'] !== 'string' || !/^https:\/\/[^\s]+$/i.test(entry['tdm-policy'])) {
        pushFinding(
          findings,
          lines,
          'CRAWL-004',
          relPath,
          1,
          `TDMRep rule at index ${idx} 'tdm-policy' must be an absolute https:// URL.`,
          String(entry['tdm-policy']),
          { severity: 'error' },
        );
      }
    }
  }
}

// CRAWL-013 for A2A .well-known/agent.json
function scanAgentJson(relPath, content, lines, findings) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    pushFinding(
      findings,
      lines,
      'CRAWL-013',
      relPath,
      1,
      `Invalid JSON in A2A Agent Card '${relPath}': ${err.message}`,
      lines[0]?.trim() || '',
    );
    return;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    pushFinding(
      findings,
      lines,
      'CRAWL-013',
      relPath,
      1,
      'A2A Agent Card (.well-known/agent.json) must be a JSON object.',
      relPath,
    );
    return;
  }

  const missing = [];
  if (typeof parsed.name !== 'string' || !parsed.name.trim()) missing.push('name');
  if (typeof parsed.url !== 'string' || !parsed.url.trim()) missing.push('url');
  if (typeof parsed.version !== 'string' || !parsed.version.trim()) missing.push('version');
  if (!parsed.capabilities || typeof parsed.capabilities !== 'object' || Array.isArray(parsed.capabilities)) {
    missing.push('capabilities');
  }

  if (missing.length > 0) {
    pushFinding(
      findings,
      lines,
      'CRAWL-013',
      relPath,
      1,
      `A2A Agent Card is missing required field(s): ${missing.join(', ')}.`,
      relPath,
    );
  }

  if (typeof parsed.url === 'string' && parsed.url.trim() && !/^https:\/\/[^\s]+$/i.test(parsed.url.trim())) {
    pushFinding(
      findings,
      lines,
      'CRAWL-013',
      relPath,
      1,
      `A2A Agent Card 'url' must use https:// (found '${parsed.url}').`,
      parsed.url,
    );
  }
}

// CRAWL-002 & CRAWL-014 for HTML <meta name="robots"> and <meta name="tdm-reservation">
function scanHtmlMeta(relPath, content, lines, findings) {
  const metaTagRe = /<meta\b[^>]*>/gi;
  const robotsDirectives = new Map();
  let hasHtmlTdm = false;

  const lineOffset = (idx) => {
    let ln = 1;
    for (let k = 0; k < idx; k += 1) {
      if (content.charCodeAt(k) === 10) ln += 1;
    }
    return ln;
  };

  for (const m of content.matchAll(metaTagRe)) {
    const tag = m[0];
    const nameMatch = tag.match(/\bname\s*=\s*["']([^"']+)["']/i);
    const contentMatch = tag.match(/\bcontent\s*=\s*["']([^"']*)["']/i);
    if (!nameMatch || !contentMatch) continue;

    const metaName = nameMatch[1].trim().toLowerCase();
    const metaContent = contentMatch[1].trim();
    const ln = lineOffset(m.index);

    if (metaName === 'tdm-reservation') {
      hasHtmlTdm = true;
      if (metaContent !== '0' && metaContent !== '1') {
        pushFinding(
          findings,
          lines,
          'CRAWL-014',
          relPath,
          ln,
          `Invalid HTML <meta name="tdm-reservation"> content '${metaContent}'; EU/W3C TDMRep expects '0' or '1'.`,
          tag,
        );
      }
      continue;
    }

    if (metaName === 'robots' || metaName === 'googlebot') {
      const tokens = metaContent
        .toLowerCase()
        .split(/[,\s]+/)
        .map((t) => t.trim())
        .filter(Boolean);

      for (const tok of tokens) {
        if (!robotsDirectives.has(tok)) robotsDirectives.set(tok, ln);
      }

      // CRAWL-002: root index.html accidentally marked noindex in production
      const posix = toPosixPath(relPath).toLowerCase();
      if (
        !isNonProdPath(posix) &&
        (posix === 'index.html' || posix.endsWith('/index.html')) &&
        metaName === 'robots' &&
        tokens.includes('noindex')
      ) {
        pushFinding(
          findings,
          lines,
          'CRAWL-002',
          relPath,
          ln,
          'Production index.html declares <meta name="robots" content="noindex">, blocking search engine indexing.',
          tag,
        );
      }
    }
  }

  if (robotsDirectives.has('index') && robotsDirectives.has('noindex')) {
    pushFinding(
      findings,
      lines,
      'CRAWL-014',
      relPath,
      robotsDirectives.get('noindex'),
      'Conflicting HTML <meta name="robots"> directives: both "index" and "noindex" declared on the same page.',
      'index + noindex conflict',
    );
  }
  if (robotsDirectives.has('follow') && robotsDirectives.has('nofollow')) {
    pushFinding(
      findings,
      lines,
      'CRAWL-014',
      relPath,
      robotsDirectives.get('nofollow'),
      'Conflicting HTML <meta name="robots"> directives: both "follow" and "nofollow" declared on the same page.',
      'follow + nofollow conflict',
    );
  }

  return { hasHtmlTdm };
}

export function scanFileRules(relPath, content, kind, config = {}, context = {}) {
  if (!kind || kind === 'ignore') return { findings: [], hasHtmlTdm: false };
  const findings = [];
  const lines = String(content || '').split('\n');
  let hasHtmlTdm = false;

  switch (kind) {
    case 'robots':
      scanRobotsTxt(relPath, content, lines, config, findings);
      break;
    case 'llms-txt':
    case 'llms-full-txt':
      scanLlmsTxt(relPath, content, lines, kind, config, context, findings);
      break;
    case 'sitemap':
      scanSitemapXml(relPath, content, lines, config, findings);
      break;
    case 'security-txt':
      scanSecurityTxt(relPath, content, lines, config, findings);
      break;
    case 'tdmrep':
      scanTdmRepJson(relPath, content, lines, findings);
      break;
    case 'agent-json':
      scanAgentJson(relPath, content, lines, findings);
      break;
    case 'html': {
      const res = scanHtmlMeta(relPath, content, lines, findings);
      hasHtmlTdm = res.hasHtmlTdm;
      break;
    }
    default:
      break;
  }

  return { findings, hasHtmlTdm };
}

export function checkDirectoryTdmCoverage(files, hasHtmlTdm, findings) {
  const hasTdmRepFile = files.some((f) => f.kind === 'tdmrep');
  if (hasTdmRepFile || hasHtmlTdm) return;

  const anchorFile =
    files.find((f) => f.kind === 'robots') ||
    files.find((f) => f.kind === 'llms-txt') ||
    files.find((f) => f.kind === 'html');

  if (!anchorFile) return;

  const rule = RULE_MAP.get('CRAWL-004');
  if (!rule) return;
  findings.push(
    createFinding(rule, {
      file: anchorFile.path,
      line: 1,
      message:
        'Web root is missing EU DSM Art. 4 Text & Data Mining reservation (.well-known/tdmrep.json or HTML <meta name="tdm-reservation">).',
      evidence: 'No .well-known/tdmrep.json or tdm-reservation meta tag found',
    }),
  );
}
