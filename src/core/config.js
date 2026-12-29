import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = Object.freeze([
  '.git',
  'node_modules',
  'vendor',
  'target',
  'dist',
  'build',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.gradle',
]);

export const DEFAULT_REQUIRED_AI_BOTS = Object.freeze([
  'GPTBot',
  'ClaudeBot',
  'Google-Extended',
  'PerplexityBot',
  'CCBot',
  'Bytespider',
  'Applebot-Extended',
]);

const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
const VALID_SEVERITIES = new Set(['error', 'warning', 'note', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    failOn: 'error',
    strict: false,
    maxLlmsTxtChars: 100000,
    maxSitemapUrls: 50000,
    referenceDate: '',
    requiredAiBots: [...DEFAULT_REQUIRED_AI_BOTS],
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    disableRules: [],
    ruleSeverities: {},
  };
}

function normalizeStringList(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value
      .map((item) => String(item).trim())
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}' value: expected array or comma-separated string.`);
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();

  let fileToRead = '';
  if (configPath) {
    fileToRead = path.isAbsolute(configPath)
      ? configPath
      : path.resolve(rootDir, configPath);
    if (!fs.existsSync(fileToRead)) {
      throw new ConfigError(`Config file not found: '${fileToRead}'.`);
    }
  } else {
    const candidate = path.join(path.resolve(rootDir), DEFAULT_CONFIG_FILENAME);
    if (fs.existsSync(candidate)) {
      fileToRead = candidate;
    }
  }

  let fileConfig = {};
  if (fileToRead) {
    let raw;
    try {
      raw = fs.readFileSync(fileToRead, 'utf8');
    } catch (err) {
      throw new ConfigError(`Failed to read config file '${fileToRead}': ${err.message}`);
    }
    try {
      fileConfig = JSON.parse(raw);
    } catch (err) {
      throw new ConfigError(`Invalid JSON in config file '${fileToRead}': ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
      throw new ConfigError(`Config file '${fileToRead}' must contain a JSON object.`);
    }
  }

  const mergeLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    const ignorePaths = normalizeStringList(layer.ignorePaths, 'ignorePaths');
    if (ignorePaths !== undefined) {
      config.ignorePaths = [...new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths])];
    }

    const disableRules = normalizeStringList(layer.disableRules, 'disableRules');
    if (disableRules !== undefined) {
      config.disableRules = [
        ...new Set([...config.disableRules, ...disableRules.map((s) => s.toUpperCase())]),
      ];
    }

    const bots = normalizeStringList(layer.requiredAiBots, 'requiredAiBots');
    if (bots !== undefined) {
      config.requiredAiBots = bots;
    }

    const maxCharsRaw = layer.maxLlmsTxtChars ?? layer.maxLlmsChars;
    if (maxCharsRaw !== undefined && maxCharsRaw !== '') {
      const parsed = Number(maxCharsRaw);
      if (!Number.isInteger(parsed) || parsed < 100 || parsed > 10000000) {
        throw new ConfigError(
          `Invalid 'maxLlmsTxtChars' value: '${maxCharsRaw}'. Expected integer between 100 and 10000000.`,
        );
      }
      config.maxLlmsTxtChars = parsed;
    }

    if (layer.maxSitemapUrls !== undefined && layer.maxSitemapUrls !== '') {
      const parsed = Number(layer.maxSitemapUrls);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 50000) {
        throw new ConfigError(
          `Invalid 'maxSitemapUrls' value: '${layer.maxSitemapUrls}'. Expected integer between 1 and 50000.`,
        );
      }
      config.maxSitemapUrls = parsed;
    }

    if (layer.referenceDate !== undefined && layer.referenceDate !== '') {
      const ts = Date.parse(String(layer.referenceDate));
      if (Number.isNaN(ts)) {
        throw new ConfigError(
          `Invalid 'referenceDate' value: '${layer.referenceDate}'. Expected valid ISO-8601 date.`,
        );
      }
      config.referenceDate = new Date(ts).toISOString();
    }

    if (layer.strict !== undefined) {
      config.strict = Boolean(layer.strict);
    }

    if (layer.failOn !== undefined && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value: '${layer.failOn}'. Expected 'error', 'warning', or 'none'.`,
        );
      }
      config.failOn = failOn;
    }

    if (
      layer.ruleSeverities &&
      typeof layer.ruleSeverities === 'object' &&
      !Array.isArray(layer.ruleSeverities)
    ) {
      for (const [key, val] of Object.entries(layer.ruleSeverities)) {
        const sev = String(val).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(sev)) {
          throw new ConfigError(
            `Invalid severity '${val}' for rule '${key}'. Expected 'error', 'warning', 'note', or 'off'.`,
          );
        }
        config.ruleSeverities[key.trim().toUpperCase()] = sev;
      }
    }
  };

  mergeLayer(fileConfig);
  mergeLayer(overrides);

  return {
    ...config,
    policyFile: fileToRead || '',
  };
}

export function shouldFailGate({ errors, warnings, failOn = 'error', strict = false }) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (strict || mode === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
