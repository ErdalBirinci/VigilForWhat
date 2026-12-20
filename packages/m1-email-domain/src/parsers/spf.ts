import { isIP } from 'node:net';

export type SpfQualifier = '+' | '-' | '~' | '?';
export type SpfMechanismName = 'all' | 'include' | 'a' | 'mx' | 'ptr' | 'ip4' | 'ip6' | 'exists';

export interface SpfMechanism {
  raw: string;
  qualifier: SpfQualifier;
  name: SpfMechanismName;
  value?: string;
  cidr4?: number;
  cidr6?: number;
}

export interface SpfModifier {
  name: string;
  value: string;
}

export interface ParsedSpf {
  raw: string;
  terms: SpfMechanism[];
  modifiers: SpfModifier[];
  redirect?: string;
  exp?: string;
  errors: string[];
}

const QUALIFIERS = new Set(['+', '-', '~', '?']);
const MECHANISM_PATTERN = /^(include|exists|ip4|ip6|a|mx|ptr|all)(?=$|[:/])/i;
const LOOKUP_MECHANISMS = new Set<SpfMechanismName>(['include', 'a', 'mx', 'ptr', 'exists']);

export function isSpfRecord(txt: string): boolean {
  return /^v=spf1(?:\s|$)/i.test(txt.trim());
}

function isValidDomainSpec(value: string): boolean {
  const normalized = value.replace(/\.$/, '');
  if (!normalized || normalized.length > 253 || /\s/.test(normalized)) return false;
  if (normalized.includes('%')) {
    if (!/^[A-Za-z0-9._%{}+\-:,/]+$/.test(normalized)) return false;
    const replaced = normalized.replace(/%\{[a-z0-9_.-]+\d*r?\}/gi, 'macro');
    return /^[A-Za-z0-9._-]+$/.test(replaced) && !replaced.includes('%');
  }
  return /^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(
    normalized,
  );
}

function parseCidrPair(rest: string): { cidr4?: number; cidr6?: number; error?: string } {
  if (!rest.startsWith('/')) return { error: `unexpected text "${rest}"` };
  const segments = rest.slice(1).split('/');
  let raw4: string | undefined;
  let raw6: string | undefined;
  if (segments.length === 1) {
    raw4 = segments[0];
  } else if (segments.length === 2) {
    if (segments[0]) raw4 = segments[0];
    raw6 = segments[1];
  } else if (segments.length === 3 && segments[1] === '') {
    raw4 = segments[0];
    raw6 = segments[2];
  } else {
    return { error: `invalid CIDR length "${rest}"` };
  }
  const result: { cidr4?: number; cidr6?: number; error?: string } = {};
  if (raw4 !== undefined) {
    if (!/^\d{1,2}$/.test(raw4) || Number(raw4) > 32) return { error: `invalid IPv4 CIDR length "${raw4}"` };
    result.cidr4 = Number(raw4);
  }
  if (raw6 !== undefined) {
    if (!/^\d{1,3}$/.test(raw6) || Number(raw6) > 128) return { error: `invalid IPv6 CIDR length "${raw6}"` };
    result.cidr6 = Number(raw6);
  }
  return result;
}

/** Parses one SPF record. It collects syntax errors instead of throwing, so one bad term can be reported. */
export function parseSpf(record: string): ParsedSpf {
  const raw = record.trim();
  const errors: string[] = [];
  const terms: SpfMechanism[] = [];
  const modifiers: SpfModifier[] = [];
  const result: ParsedSpf = { raw, terms, modifiers, errors };

  if (!isSpfRecord(raw)) {
    errors.push('Record does not start with v=spf1');
    return result;
  }

  const tokens = raw.split(/\s+/).slice(1).filter(Boolean);
  for (const token of tokens) {
    if (token.includes('=')) {
      const equals = token.indexOf('=');
      const name = token.slice(0, equals).toLowerCase();
      const value = token.slice(equals + 1);
      if (QUALIFIERS.has(token[0] ?? '')) {
        errors.push(`${token}: modifiers do not take a qualifier`);
        continue;
      }
      if (!/^[a-z][a-z0-9._-]*$/.test(name)) {
        errors.push(`${token}: invalid modifier name`);
        continue;
      }
      if (!value) {
        errors.push(`${token}: modifier has an empty value`);
        continue;
      }
      modifiers.push({ name, value });
      if (name === 'redirect') {
        if (!isValidDomainSpec(value)) errors.push(`${token}: invalid redirect target`);
        else result.redirect = value.replace(/\.$/, '');
      } else if (name === 'exp') {
        if (!isValidDomainSpec(value)) errors.push(`${token}: invalid exp target`);
        else result.exp = value.replace(/\.$/, '');
      }
      continue;
    }

    let qualifier: SpfQualifier = '+';
    let body = token;
    if (QUALIFIERS.has(body[0] ?? '')) {
      qualifier = body[0] as SpfQualifier;
      body = body.slice(1);
    }
    if (!body) {
      errors.push(`${token}: empty mechanism`);
      continue;
    }

    const match = MECHANISM_PATTERN.exec(body);
    if (!match) {
      errors.push(`${token}: unknown mechanism`);
      continue;
    }
    const name = match[1]!.toLowerCase() as SpfMechanismName;
    let rest = body.slice(match[0].length);

    if (name === 'all') {
      if (rest) errors.push(`${token}: all does not take an argument`);
      terms.push({ raw: token, qualifier, name });
      continue;
    }

    let value: string | undefined;
    if (rest.startsWith(':')) {
      const slash = rest.indexOf('/', 1);
      value = slash === -1 ? rest.slice(1) : rest.slice(1, slash);
      rest = slash === -1 ? '' : rest.slice(slash);
      if (!value) {
        errors.push(`${token}: missing value after ":"`);
        continue;
      }
    }

    if (name === 'include' || name === 'exists') {
      if (value === undefined) {
        errors.push(`${token}: ${name} requires a domain`);
        continue;
      }
      if (rest) {
        errors.push(`${token}: ${name} does not take a CIDR length`);
        continue;
      }
      if (!isValidDomainSpec(value)) {
        errors.push(`${token}: invalid domain "${value}"`);
        continue;
      }
      terms.push({ raw: token, qualifier, name, value: value.replace(/\.$/, '') });
      continue;
    }

    if (name === 'ip4' || name === 'ip6') {
      if (value === undefined) {
        errors.push(`${token}: ${name} requires an address`);
        continue;
      }
      const expectedFamily = name === 'ip4' ? 4 : 6;
      if (isIP(value) !== expectedFamily) {
        errors.push(`${token}: invalid ${name} address "${value}"`);
        continue;
      }
      const cidr = rest ? parseCidrPair(rest) : {};
      if (cidr.error) {
        errors.push(`${token}: ${cidr.error}`);
        continue;
      }
      // ip6: with a CIDR pair only uses the IPv4 part first. Reject a mixed form for ip6.
      const max = expectedFamily === 4 ? 32 : 128;
      const prefix = expectedFamily === 4 ? cidr.cidr4 : (cidr.cidr6 ?? cidr.cidr4);
      if (prefix !== undefined && prefix > max) {
        errors.push(`${token}: CIDR length exceeds ${max}`);
        continue;
      }
      terms.push({
        raw: token,
        qualifier,
        name,
        value,
        cidr4: expectedFamily === 4 ? prefix : undefined,
        cidr6: expectedFamily === 6 ? prefix : undefined,
      });
      continue;
    }

    // a, mx and ptr
    if (value !== undefined && !isValidDomainSpec(value)) {
      errors.push(`${token}: invalid domain "${value}"`);
      continue;
    }
    if (name === 'ptr' && rest) {
      errors.push(`${token}: ptr does not take a CIDR length`);
      continue;
    }
    let cidr4: number | undefined;
    let cidr6: number | undefined;
    if (rest) {
      const cidr = parseCidrPair(rest);
      if (cidr.error) {
        errors.push(`${token}: ${cidr.error}`);
        continue;
      }
      cidr4 = cidr.cidr4;
      cidr6 = cidr.cidr6;
    }
    terms.push({
      raw: token,
      qualifier,
      name,
      value: value?.replace(/\.$/, ''),
      cidr4,
      cidr6,
    });
  }

  return result;
}

export function countDirectLookupTerms(parsed: ParsedSpf): number {
  return parsed.terms.filter((term) => LOOKUP_MECHANISMS.has(term.name)).length + (parsed.redirect ? 1 : 0);
}

export function getDirectAll(parsed: ParsedSpf): { qualifier: SpfQualifier; raw: string } | undefined {
  const term = parsed.terms.find((item) => item.name === 'all');
  return term ? { qualifier: term.qualifier, raw: term.raw } : undefined;
}
