export type MtaStsMode = 'enforce' | 'testing' | 'none';

export interface MtaStsPolicy {
  raw: string;
  version?: string;
  mode?: MtaStsMode;
  mx: string[];
  maxAge?: number;
  errors: string[];
  valid: boolean;
}

const MODES = new Set(['enforce', 'testing', 'none']);
const MAX_MAX_AGE = 31_557_600;
const MX_PATTERN = /^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

/** Parses an MTA-STS policy as defined by RFC 8461. */
export function parseMtaStsPolicy(text: string): MtaStsPolicy {
  const raw = text.replace(/^\uFEFF/, '');
  const errors: string[] = [];
  const fields = new Map<string, string[]>();
  const lines = raw.split(/\r?\n/);

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) {
      errors.push(`Line ${index + 1}: expected "key: value"`);
      return;
    }
    const key = trimmed.slice(0, colon).trim().toLowerCase();
    const value = trimmed.slice(colon + 1).trim();
    if (!/^[a-z_]+$/.test(key)) {
      errors.push(`Line ${index + 1}: invalid field name`);
      return;
    }
    const list = fields.get(key) ?? [];
    list.push(value);
    fields.set(key, list);
  });

  const single = (key: string): string | undefined => {
    const values = fields.get(key);
    if (!values) return undefined;
    if (values.length > 1) errors.push(`Field ${key} appears more than once`);
    return values[0];
  };

  const version = single('version');
  if (version === undefined) errors.push('Missing version');
  else if (version !== 'STSv1') errors.push('version must be STSv1');

  const modeValue = single('mode');
  let mode: MtaStsMode | undefined;
  if (modeValue === undefined) errors.push('Missing mode');
  else if (!MODES.has(modeValue)) errors.push('mode must be enforce, testing or none');
  else mode = modeValue as MtaStsMode;

  const mxValues = fields.get('mx') ?? [];
  const mx: string[] = [];
  if (mxValues.length === 0) errors.push('At least one mx field is required');
  for (const value of mxValues) {
    if (!MX_PATTERN.test(value)) errors.push(`Invalid mx pattern "${value}"`);
    else mx.push(value.toLowerCase());
  }

  const maxAgeValue = single('max_age');
  let maxAge: number | undefined;
  if (maxAgeValue === undefined) errors.push('Missing max_age');
  else if (!/^\d{1,9}$/.test(maxAgeValue)) errors.push('max_age must be an integer number of seconds');
  else if (Number(maxAgeValue) < 1 || Number(maxAgeValue) > MAX_MAX_AGE) errors.push('max_age is out of range');
  else maxAge = Number(maxAgeValue);

  return { raw, version, mode, mx, maxAge, errors, valid: errors.length === 0 };
}
