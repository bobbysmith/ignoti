import type { FastifyServerOptions } from 'fastify';

/**
 * Fastify trusts no proxy for a bare hop count, because a count cannot check
 * that the nearest peer is a proxy. Trusting the last `n` hops is still right
 * when the server is reachable only through its proxy, as on Render, Fly and
 * Railway, so a count becomes that function here.
 */
export function trustProxyOption(
  value: boolean | string | number
): FastifyServerOptions['trustProxy'] {
  if (typeof value !== 'number') return value;
  return (_address, hop) => hop < value;
}
