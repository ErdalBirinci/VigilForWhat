/** Formats an ISO timestamp in UTC without relying on the browser locale, so server and client output match. */
export function formatUtc(value: string | null | undefined): string {
  if (!value) return 'Not recorded';
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return value;
  return `${new Date(time).toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export function shortHash(value: string, length = 16): string {
  return value.length > length ? `${value.slice(0, length)}…` : value;
}
