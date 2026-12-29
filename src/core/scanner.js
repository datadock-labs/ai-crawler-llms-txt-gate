import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 5 * 1024 * 1024;

export function classifyFile(relPath, content = '') {
  const posix = toPosixPath(relPath).toLowerCase();
  const base = getBasename(posix);
  const ext = getExtension(posix);

  if (
    base === '.datadock-policy.json' ||
    base === 'package.json' ||
    base === 'package-lock.json' ||
    base === 'action.yml' ||
    base === 'action.yaml' ||
    posix.includes('.github/workflows/')
  ) {
    return 'ignore';
  }

  if (base === 'robots.txt') return 'robots';
  if (base === 'llms.txt') return 'llms-txt';
  if (base === 'llms-full.txt') return 'llms-full-txt';
  if (base === 'security.txt') return 'security-txt';
  if (base === 'tdmrep.json') return 'tdmrep';
  if (
    base === 'agent.json' ||
    base === 'agent-card.json'
  ) {
    if (posix.includes('.well-known/') || /"(?:capabilities|skills|protocolVersion|agent)"/i.test(content)) {
      return 'agent-json';
    }
    if (base === 'agent.json' || base === 'agent-card.json') return 'agent-json';
  }

  if (ext === '.xml' && (base.includes('sitemap') || /<(?:urlset|sitemapindex)\b/i.test(content))) {
    return 'sitemap';
  }

  if (ext === '.html' || ext === '.htm') {
    return 'html';
  }

  return 'ignore';
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      kind: 'ignore',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    kind: isBinary ? 'ignore' : classifyFile(relPath, content),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(targetPath, config = {}) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const ignorePaths = config.ignorePaths || [];

  if (stat.isFile()) {
    const entry = readFileEntry(resolved, path.basename(resolved));
    return {
      mode: 'scan',
      isDirectoryScan: false,
      rootDir: path.dirname(resolved),
      files: entry ? [entry] : [],
      allRelPaths: entry ? [entry.path] : [],
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Scan path is neither a file nor a directory: ${resolved}`);
  }

  const files = [];
  walkDirectory(resolved, resolved, ignorePaths, files);

  return {
    mode: 'scan',
    isDirectoryScan: true,
    rootDir: resolved,
    files,
    allRelPaths: files.map((f) => f.path),
  };
}
