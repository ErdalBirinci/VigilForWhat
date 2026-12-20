import { describe, expect, it } from 'vitest';
import { classifyAddress, isBlockedAddress } from '../src';

describe('classifyAddress', () => {
  it.each([
    '127.0.0.1',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.1',
    '169.254.169.254',
    '169.254.170.2',
    '168.63.129.16',
    '100.100.100.200',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '192.0.2.10',
    '198.18.0.1',
    '::',
    '::1',
    'fe80::1',
    'fc00::1',
    'fd00:ec2::254',
    'ff02::1',
    '2001:db8::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:168.63.129.16',
    '64:ff9b::7f00:1',
    '2002:7f00:1::',
    '2001::1',
    'not-an-ip',
    'fe80::1%eth0',
  ])('blocks %s', (address) => {
    const result = classifyAddress(address);
    expect(result.blocked).toBe(true);
    expect(result.reason).toBeTruthy();
    expect(isBlockedAddress(address)).toBe(true);
  });

  it.each(['1.1.1.1', '8.8.8.8', '93.184.216.34', '104.16.132.229', '2606:4700:4700::1111', '2a00:1450:4001:80f::200e'])(
    'allows public address %s',
    (address) => {
      expect(classifyAddress(address).blocked).toBe(false);
    },
  );

  it('strips brackets from IPv6 literals', () => {
    expect(classifyAddress('[::1]')).toMatchObject({ blocked: true, family: 'ipv6' });
    expect(classifyAddress('[2606:4700:4700::1111]')).toMatchObject({ blocked: false, family: 'ipv6' });
  });
});
