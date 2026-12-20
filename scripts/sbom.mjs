#!/usr/bin/env node
/**
 * Generates a lightweight CycloneDX 1.5 SBOM from pnpm-lock.yaml.
 * Usage: node scripts/sbom.mjs [output-file]
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const outputPath = process.argv[2] ? join(process.cwd(), process.argv[2]) : null;

const rootPackage = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
const lockfile = parseYaml(readFileSync(join(repoRoot, 'pnpm-lock.yaml'), 'utf8'));

function splitNameVersion(key) {
  const at = key.lastIndexOf('@');
  if (at <= 0) return null;
  const name = key.slice(0, at);
  const version = key.slice(at + 1);
  if (!name || !version) return null;
  return { name, version };
}

function purlFor(name, version) {
  const encodedName = name.startsWith('@') ? `%40${name.slice(1).replace('/', '%2F')}` : name;
  return `pkg:npm/${encodedName}@${version}`;
}

const components = [];
const seen = new Set();

for (const key of Object.keys(lockfile.packages ?? {}).sort()) {
  // Skip peer-suffixed keys (for example 1.2.3(react@19.1.0)); the plain package entry is also present.
  if (key.includes('(')) continue;
  const parsed = splitNameVersion(key);
  if (!parsed) continue;
  const bomRef = `${parsed.name}@${parsed.version}`;
  if (seen.has(bomRef)) continue;
  seen.add(bomRef);
  const entry = lockfile.packages[key] ?? {};
  const integrity = entry.resolution?.integrity;
  components.push({
    type: 'library',
    'bom-ref': bomRef,
    name: parsed.name,
    version: parsed.version,
    purl: purlFor(parsed.name, parsed.version),
    ...(integrity ? { hashes: [{ alg: 'SHA-512', content: String(integrity).replace(/^sha512-/, '') }] } : {}),
  });
}

const sbom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: [{ vendor: 'VigilForWhat', name: 'scripts/sbom.mjs' }],
    component: {
      type: 'application',
      name: rootPackage.name ?? 'vigilforwhat',
      version: rootPackage.version ?? '0.0.0',
    },
  },
  components,
};

const serialized = `${JSON.stringify(sbom, null, 2)}\n`;
if (outputPath) {
  writeFileSync(outputPath, serialized, 'utf8');
  process.stdout.write(`SBOM written to ${outputPath} (${components.length} components).\n`);
} else {
  process.stdout.write(serialized);
}
