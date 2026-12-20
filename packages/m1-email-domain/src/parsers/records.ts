export interface ParsedTlsRpt {
  raw: string;
  rua: string[];
  errors: string[];
  valid: boolean;
}

export function isTlsRptRecord(txt: string): boolean {
  return /^v=TLSRPTv1\s*(?:;|$)/i.test(txt.trim());
}

function validTlsRptUri(uri: string): boolean {
  return /^mailto:[^\s@]+@[^\s@]+$/i.test(uri) || /^https:\/\/[^\s]+$/i.test(uri);
}

/** Parses a TLS-RPT record (RFC 8460). */
export function parseTlsRpt(txt: string): ParsedTlsRpt {
  const raw = txt.trim();
  const errors: string[] = [];
  const tags: Record<string, string> = {};
  const parts = raw
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
  parts.forEach((part, index) => {
    const equals = part.indexOf('=');
    if (equals <= 0) {
      errors.push(`Invalid tag "${part}"`);
      return;
    }
    const name = part.slice(0, equals).trim().toLowerCase();
    const value = part.slice(equals + 1).trim();
    if (index === 0 && (name !== 'v' || value.toLowerCase() !== 'tlsrptv1')) {
      errors.push('v=TLSRPTv1 must be the first tag');
    }
    if (name in tags) {
      errors.push(`Duplicate tag "${name}"`);
      return;
    }
    tags[name] = value;
  });
  if (tags.v?.toLowerCase() !== 'tlsrptv1') errors.push('Missing v=TLSRPTv1');
  if (!('rua' in tags) || !tags.rua) {
    errors.push('Missing rua reporting destination');
  }
  const rua = (tags.rua ?? '')
    .split(',')
    .map((uri) => uri.trim())
    .filter(Boolean);
  if ('rua' in tags && rua.length === 0) errors.push('rua must contain at least one URI');
  for (const uri of rua) {
    if (!validTlsRptUri(uri)) errors.push(`Invalid rua URI "${uri}"`);
  }
  return { raw, rua, errors, valid: errors.length === 0 };
}

export interface ParsedBimi {
  raw: string;
  tags: Record<string, string>;
  valid: boolean;
}

/** Best-effort BIMI record parser. Used for information only, never for scoring. */
export function parseBimi(txt: string): ParsedBimi {
  const raw = txt.trim();
  const tags: Record<string, string> = {};
  for (const part of raw.split(';').map((item) => item.trim()).filter(Boolean)) {
    const equals = part.indexOf('=');
    if (equals <= 0) continue;
    tags[part.slice(0, equals).trim().toLowerCase()] = part.slice(equals + 1).trim();
  }
  return { raw, tags, valid: tags.v?.toLowerCase() === 'bimi1' };
}

export interface ParsedDkim {
  raw: string;
  tags: Record<string, string>;
  keyType: string;
  publicKey: string;
  revoked: boolean;
  errors: string[];
  valid: boolean;
}

export function looksLikeDkimRecord(txt: string): boolean {
  return /(?:^|;)\s*(?:v\s*=\s*DKIM1|p\s*=)/i.test(txt.trim());
}

/** Parses a DKIM public key record (RFC 6376). An empty p= value means the key is revoked. */
export function parseDkimRecord(txt: string): ParsedDkim {
  const raw = txt.trim();
  const errors: string[] = [];
  const tags: Record<string, string> = {};
  for (const part of raw.split(';').map((item) => item.trim()).filter(Boolean)) {
    const equals = part.indexOf('=');
    if (equals <= 0) {
      errors.push(`Invalid tag "${part}"`);
      continue;
    }
    const name = part.slice(0, equals).trim().toLowerCase();
    const value = part.slice(equals + 1).trim();
    if (name in tags) {
      errors.push(`Duplicate tag "${name}"`);
      continue;
    }
    tags[name] = value;
  }
  if ('v' in tags && tags.v?.toUpperCase() !== 'DKIM1') errors.push('v tag must be DKIM1');
  if (!('p' in tags)) errors.push('Missing p= public key tag');
  const publicKey = (tags.p ?? '').replace(/\s+/g, '');
  const revoked = 'p' in tags && publicKey.length === 0;
  if (!revoked && 'p' in tags && !/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey)) {
    errors.push('p= public key is not valid base64');
  }
  const keyType = (tags.k ?? 'rsa').toLowerCase();
  return {
    raw,
    tags,
    keyType,
    publicKey,
    revoked,
    errors,
    valid: errors.length === 0 && !revoked && publicKey.length > 0,
  };
}
