export type DmarcPolicy = 'none' | 'quarantine' | 'reject';
export type DmarcAlignment = 'r' | 's';

export interface DmarcRecord {
  raw: string;
  tags: Record<string, string>;
  policy?: DmarcPolicy;
  subdomainPolicy?: DmarcPolicy;
  pct: number;
  rua: string[];
  ruf: string[];
  adkim?: DmarcAlignment;
  aspf?: DmarcAlignment;
  valid: boolean;
  errors: string[];
}

const POLICIES = new Set(['none', 'quarantine', 'reject']);

export function isDmarcRecord(txt: string): boolean {
  return /(?:^|;)\s*v\s*=\s*DMARC1\s*(?:;|$)/i.test(txt.trim());
}

function validReportUri(uri: string, allowHttps: boolean): boolean {
  if (/^mailto:[^\s@]+@[^\s@]+$/i.test(uri)) return true;
  if (allowHttps && /^https:\/\/[^\s]+$/i.test(uri)) return true;
  return false;
}

/** Parses a DMARC record. Unknown tags are ignored for forward compatibility. */
export function parseDmarc(txt: string): DmarcRecord {
  const raw = txt.trim();
  const errors: string[] = [];
  const tags: Record<string, string> = {};
  const parts = raw
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);

  if (parts.length === 0) errors.push('Record is empty');

  parts.forEach((part, index) => {
    const equals = part.indexOf('=');
    if (equals <= 0) {
      errors.push(`Invalid tag "${part}"`);
      return;
    }
    const name = part.slice(0, equals).trim().toLowerCase();
    const value = part.slice(equals + 1).trim();
    if (!/^[a-z][a-z0-9_]*$/.test(name)) {
      errors.push(`Invalid tag name "${name}"`);
      return;
    }
    if (index === 0 && (name !== 'v' || value.toLowerCase() !== 'dmarc1')) {
      errors.push('v=DMARC1 must be the first tag');
    }
    if (name in tags) {
      errors.push(`Duplicate tag "${name}"`);
      return;
    }
    tags[name] = value;
  });

  if (!('v' in tags)) errors.push('Missing v=DMARC1');
  else if (tags.v?.toLowerCase() !== 'dmarc1') errors.push('v tag must be DMARC1');

  const parsePolicy = (name: 'p' | 'sp'): DmarcPolicy | undefined => {
    const value = tags[name]?.toLowerCase();
    if (value === undefined) return undefined;
    if (!POLICIES.has(value)) {
      errors.push(`Tag ${name} must be none, quarantine or reject`);
      return undefined;
    }
    return value as DmarcPolicy;
  };

  const policy = parsePolicy('p');
  if (!('p' in tags)) errors.push('Missing required p tag');
  const subdomainPolicy = parsePolicy('sp');

  let pct = 100;
  if ('pct' in tags) {
    if (!/^\d{1,3}$/.test(tags.pct ?? '') || Number(tags.pct) < 0 || Number(tags.pct) > 100) {
      errors.push('pct must be an integer from 0 to 100');
      pct = 0;
    } else {
      pct = Number(tags.pct);
    }
  }

  const parseAlignment = (name: 'adkim' | 'aspf'): DmarcAlignment | undefined => {
    const value = tags[name]?.toLowerCase();
    if (value === undefined) return undefined;
    if (value !== 'r' && value !== 's') {
      errors.push(`${name} must be r or s`);
      return undefined;
    }
    return value;
  };
  const adkim = parseAlignment('adkim');
  const aspf = parseAlignment('aspf');

  const parseUris = (name: 'rua' | 'ruf'): string[] => {
    const value = tags[name];
    if (value === undefined || value === '') return [];
    const uris = value
      .split(',')
      .map((uri) => uri.trim())
      .filter(Boolean);
    for (const uri of uris) {
      if (!validReportUri(uri, name === 'rua')) errors.push(`Invalid ${name} URI "${uri}"`);
    }
    return uris;
  };
  const rua = parseUris('rua');
  const ruf = parseUris('ruf');

  return {
    raw,
    tags,
    policy,
    subdomainPolicy,
    pct,
    rua,
    ruf,
    adkim,
    aspf,
    valid: errors.length === 0,
    errors,
  };
}
