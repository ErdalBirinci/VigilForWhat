#!/usr/bin/env node
/**
 * Lightweight secret scanner for the pre-commit hook and CI.
 * It never prints matched values, only the pattern name and location.
 *
 * Usage:
 *   node scripts/secret-scan.mjs            scan the working tree
 *   node scripts/secret-scan.mjs --staged   scan files staged in the git index
 */
import { execFileSync } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { basename, extname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const stagedMode = process.argv.includes('--staged');

const SKIP_DIRS = new Set(['node_modules', '.git', '.next', '.tools', '.pnpm-store', '.data', 'dist', 'out', 'coverage', '.turbo']);
const SKIP_FILES = new Set(['pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'next-env.d.ts']);
const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.woff', '.woff2', '.ttf', '.eot', '.map', '.sqlite', '.db',
]);
const MAX_BYTES = 2_000_000;

// High-confidence credential formats.
const HIGH_CONFIDENCE_PATTERNS = [
  { name: 'private key block', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: 'AWS access key id', regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/ },
  { name: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: 'Stripe live secret key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { name: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'OpenAI-style API key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
  { name: 'npm token', regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: 'SendGrid API key', regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/ },
];

// Generic quoted assignments such as password = "..." or api_key: "...".
const ASSIGNMENT_PATTERN =
  /\b(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*['"]([^'"\s]{12,})['"]/gi;

const PLACEHOLDER_HINTS = [
  'example', 'placeholder', 'changeme', 'change-me', 'change_me', 'replace', 'your-', 'your_', 'dummy', 'fake', 'test',
  'sample', 'redacted', 'xxxx', 'todo', 'fixme', '<', '>',
];

function isTestFile(filePath) {
  const normalized = filePath.split(sep).join('/');
  return /(^|\/)(test|tests|__tests__)\//.test(normalized) || /\.(test|spec)\.[cm]?[jt]sx?$/.test(normalized);
}

function isPlaceholder(value) {
  const lower = value.toLowerCase();
  return PLACEHOLDER_HINTS.some((hint) => lower.includes(hint));
}

function isEnvFile(filePath) {
  const name = basename(filePath).toLowerCase();
  return name === '.env' || (name.startsWith('.env.') && name !== '.env.example');
}

function fileAllowed(filePath) {
  const name = basename(filePath);
  if (SKIP_FILES.has(name)) return false;
  if (SKIP_EXTENSIONS.has(extname(name).toLowerCase())) return false;
  if (isEnvFile(filePath)) return false;
  return true;
}

function walkWorkingTree(dir, output) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkWorkingTree(fullPath, output);
    } else if (entry.isFile()) {
      output.push(relative(repoRoot, fullPath));
    }
  }
}

function stagedFiles() {
  try {
    const raw = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z'], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 20_000_000,
    });
    return raw.split('\0').filter(Boolean);
  } catch {
    process.stderr.write('Secret scan could not list staged files. Run it inside a git repository.\n');
    process.exit(2);
  }
}

function readStagedFile(filePath) {
  try {
    return execFileSync('git', ['show', `:${filePath}`], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: MAX_BYTES,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

function readWorkingFile(filePath) {
  const fullPath = join(repoRoot, filePath);
  const stat = lstatSync(fullPath);
  if (!stat.isFile() || stat.size > MAX_BYTES) return null;
  const buffer = readFileSync(fullPath);
  if (buffer.includes(0)) return null;
  return buffer.toString('utf8');
}

function scanContent(filePath, content, findings) {
  const lines = content.split(/\r?\n/);
  const normalized = filePath.split(sep).join('/');
  const skipGeneric = isTestFile(filePath) || normalized.endsWith('.example');

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    for (const pattern of HIGH_CONFIDENCE_PATTERNS) {
      if (pattern.regex.test(line)) {
        findings.add({ file: normalized, line: index + 1, name: pattern.name });
      }
    }
    if (skipGeneric) continue;
    ASSIGNMENT_PATTERN.lastIndex = 0;
    let match;
    while ((match = ASSIGNMENT_PATTERN.exec(line)) !== null) {
      const value = match[1] ?? '';
      if (!isPlaceholder(value)) {
        findings.add({ file: normalized, line: index + 1, name: 'credential-like assignment' });
      }
    }
  }
}

const findings = new Map();
const candidates = stagedMode ? stagedFiles() : (() => {
  const files = [];
  walkWorkingTree(repoRoot, files);
  return files.map((file) => file.split(sep).join('/'));
})();

let checked = 0;
for (const filePath of candidates.sort()) {
  const normalized = filePath.split(sep).join('/');
  if (stagedMode && isEnvFile(normalized)) {
    findings.set(`${normalized}:1:env-file`, { file: normalized, line: 1, name: 'committed environment file' });
    continue;
  }
  if (!fileAllowed(normalized)) continue;
  const content = stagedMode ? readStagedFile(normalized) : readWorkingFile(normalized);
  if (content === null) continue;
  if (content.includes('\0')) continue;
  checked += 1;
  scanContent(normalized, content, findings);
}

if (findings.size > 0) {
  process.stderr.write('Secret scan failed: possible secrets were detected (values are not shown).\n');
  for (const finding of findings.values()) {
    process.stderr.write(`  - ${finding.file}:${finding.line}: ${finding.name}\n`);
  }
  process.stderr.write('Remove the value, rotate the credential if it was real, and stage the change again.\n');
  process.exit(1);
}

process.stdout.write(`Secret scan passed (${checked} ${stagedMode ? 'staged ' : ''}files checked).\n`);
