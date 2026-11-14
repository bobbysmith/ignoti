import type { FastifyReply, FastifyRequest } from 'fastify';

import { config } from '../config.js';
import { SESSION_COOKIE_NAME } from '../constants.js';

export function sessionCookieName(): string {
  return config.COOKIE_SECURE ? `__Host-${SESSION_COOKIE_NAME}` : SESSION_COOKIE_NAME;
}

export function readSessionCookie(req: FastifyRequest): string | undefined {
  return req.cookies[sessionCookieName()] ?? req.cookies[SESSION_COOKIE_NAME];
}

function baseOptions() {
  const secure = config.COOKIE_SECURE;
  return {
    httpOnly: true,
    secure,
    sameSite: secure ? ('none' as const) : ('lax' as const),
    path: '/',
  };
}

export function setSessionCookie(reply: FastifyReply, value: string): void {
  reply.setCookie(sessionCookieName(), value, {
    ...baseOptions(),
    maxAge: config.SESSION_TTL_SECONDS,
  });
  if (config.COOKIE_SECURE && reply.request.cookies[SESSION_COOKIE_NAME] !== undefined) {
    reply.clearCookie(SESSION_COOKIE_NAME, baseOptions());
  }
}

// Must carry the attributes the cookie was set with, or cross-site responses
// do not clear it.
export function clearSessionCookie(reply: FastifyReply): void {
  reply.clearCookie(sessionCookieName(), baseOptions());
  if (config.COOKIE_SECURE) reply.clearCookie(SESSION_COOKIE_NAME, baseOptions());
}
