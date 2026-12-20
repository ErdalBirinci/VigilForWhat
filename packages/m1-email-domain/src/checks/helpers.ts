import type { SourceResult } from '../types';

export function flatTxt(records: string[][]): string[] {
  return records.map((chunks) => chunks.join(''));
}

export function dnsResponse<T>(result: SourceResult<T>): Record<string, unknown> {
  if (result.ok) return { available: true, data: result.data };
  return { available: false, code: result.code, message: result.message };
}

export function normalizeHost(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}
