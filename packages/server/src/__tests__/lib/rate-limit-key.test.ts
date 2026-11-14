import { describe, expect, it } from 'vitest';
import { rateLimitKey } from '../../lib/rate-limit-key.js';

describe('rateLimitKey', () => {
  it('keys IPv4 on the full address', () => {
    expect(rateLimitKey('203.0.113.7')).toBe('203.0.113.7');
    expect(rateLimitKey('203.0.113.8')).toBe('203.0.113.8');
  });

  it('keys every address in one IPv6 /64 the same', () => {
    const a = rateLimitKey('2001:db8:1:2::1');
    const b = rateLimitKey('2001:db8:1:2:ffff:ffff:ffff:ffff');
    expect(a).toBe('2001:db8:1:2::/64');
    expect(b).toBe(a);
  });

  it('keeps different IPv6 /64s apart', () => {
    expect(rateLimitKey('2001:db8:1:2::1')).not.toBe(rateLimitKey('2001:db8:1:3::1'));
  });

  it('normalizes spelling differences of the same prefix', () => {
    expect(rateLimitKey('2001:0DB8:0001:0002:0:0:0:1')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('2001:db8:0:0::1')).toBe('2001:db8:0:0::/64');
    expect(rateLimitKey('::1')).toBe('0:0:0:0::/64');
  });

  it('ignores a zone id', () => {
    expect(rateLimitKey('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
  });

  it('keys IPv4-mapped IPv6 as the IPv4 address', () => {
    expect(rateLimitKey('::ffff:203.0.113.7')).toBe('203.0.113.7');
    expect(rateLimitKey('::ffff:cb00:7107')).toBe('203.0.113.7');
  });

  it('returns anything that is not an IP unchanged', () => {
    expect(rateLimitKey('unknown')).toBe('unknown');
  });
});
