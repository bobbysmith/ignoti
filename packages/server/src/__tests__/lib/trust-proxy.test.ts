import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';

import { trustProxyOption } from '../../lib/trust-proxy.js';

async function clientIp(trustProxy: boolean | string | number, forwardedFor?: string) {
  const app = Fastify({ trustProxy: trustProxyOption(trustProxy) });
  app.get('/', async req => ({ ip: req.ip }));
  const res = await app.inject({
    method: 'GET',
    url: '/',
    remoteAddress: '10.0.0.1',
    headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {},
  });
  await app.close();
  return res.json<{ ip: string }>().ip;
}

describe('trustProxyOption', () => {
  it('uses the socket address when no proxy is trusted', async () => {
    expect(await clientIp(false, '203.0.113.7')).toBe('10.0.0.1');
  });

  it('takes the address one proxy added for a hop count of 1', async () => {
    expect(await clientIp(1, '198.51.100.1, 203.0.113.7')).toBe('203.0.113.7');
  });

  it('takes the address two proxies added for a hop count of 2', async () => {
    expect(await clientIp(2, '198.51.100.1, 203.0.113.7')).toBe('198.51.100.1');
  });

  it('uses the socket address for a hop count of 0', async () => {
    expect(await clientIp(0, '203.0.113.7')).toBe('10.0.0.1');
  });

  it('trusts only peers in an IP/CIDR list', async () => {
    expect(await clientIp('10.0.0.0/8', '203.0.113.7')).toBe('203.0.113.7');
    expect(await clientIp('192.168.0.0/16', '203.0.113.7')).toBe('10.0.0.1');
  });
});
