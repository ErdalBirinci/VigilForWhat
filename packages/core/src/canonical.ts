import { createHash } from 'node:crypto';

function sortValue(value: unknown): unknown {
  if (value === null) return null;
  if (value === undefined) return null;
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value !== 'object') return value;
  if (value instanceof Date) return value.toISOString();
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64');
  }
  if (Array.isArray(value)) return value.map((item) => sortValue(item));
  const record = value as Record<string, unknown>;
  const sortedKeys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  const result: Record<string, unknown> = {};
  for (const key of sortedKeys) {
    result[key] = sortValue(record[key]);
  }
  return result;
}

/** Deterministic JSON: object keys are sorted recursively. Used for all ledger digests. */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export function sha256Hex(input: string | Uint8Array): string {
  const hash = createHash('sha256');
  hash.update(input);
  return hash.digest('hex');
}
