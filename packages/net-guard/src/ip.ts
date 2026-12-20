import ipaddr from 'ipaddr.js';

export interface AddressClassification {
  address: string;
  family: 'ipv4' | 'ipv6' | null;
  blocked: boolean;
  reason?: string;
}

/** Cloud metadata endpoints that are not already covered by private/link-local ranges. */
const EXTRA_BLOCKED_ADDRESSES = new Set([
  '168.63.129.16', // Azure WireServer / metadata endpoint (public-looking unicast address)
  '169.254.169.254', // AWS, GCP, Azure, DigitalOcean, OpenStack metadata
  '169.254.170.2', // AWS ECS task metadata
  '169.254.169.253', // AWS DNS
  '100.100.100.200', // Alibaba Cloud metadata
  '192.0.0.192', // Oracle Cloud metadata
]);

const RANGE_REASONS: Record<string, string> = {
  unspecified: 'unspecified address',
  multicast: 'multicast address',
  linkLocal: 'link-local address',
  loopback: 'loopback address',
  reserved: 'reserved address range',
  broadcasting: 'broadcast address',
  broadcast: 'broadcast address',
  carrierGradeNat: 'carrier-grade NAT range',
  private: 'private address range',
  uniqueLocal: 'unique local IPv6 address',
  ipv4Mapped: 'IPv4-mapped IPv6 address',
  rfc6145: 'IPv4-translated IPv6 address',
  rfc6052: 'NAT64 address',
  '6to4': '6to4 address',
  teredo: 'Teredo address',
  benchmarking: 'benchmarking range',
  amt: 'AMT range',
  as112: 'AS112 special-purpose range',
  as112v6: 'AS112 special-purpose range',
  orchid2: 'ORCHIDv2 range',
  droneRemoteIdProtocolEntityTags: 'special-purpose IPv6 range',
};

/** Fails closed: an address that cannot be parsed is treated as blocked. */
export function classifyAddress(address: string): AddressClassification {
  const trimmed = address.trim();
  const normalizedInput = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
  if (!normalizedInput || normalizedInput.includes('%')) {
    return { address, family: null, blocked: true, reason: 'invalid or scoped address' };
  }
  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(normalizedInput);
  } catch {
    return { address, family: null, blocked: true, reason: 'invalid address' };
  }
  const family = parsed.kind();
  const canonical = parsed.toNormalizedString();
  if (EXTRA_BLOCKED_ADDRESSES.has(canonical)) {
    return { address: canonical, family, blocked: true, reason: 'cloud metadata address' };
  }
  const range = parsed.range();
  if (range !== 'unicast') {
    return { address: canonical, family, blocked: true, reason: RANGE_REASONS[range] ?? `${range} address range` };
  }
  return { address: canonical, family, blocked: false };
}

export function isBlockedAddress(address: string): boolean {
  return classifyAddress(address).blocked;
}
