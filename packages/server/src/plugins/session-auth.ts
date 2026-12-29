import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { canonicalJson, canonicalRequestUrl } from '@ignoti/shared';
import type { FastifyBaseLogger, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { config } from '../config.js';
import {
  AUTH_HEADERS,
  ERROR_CODES,
  NONCE_RETENTION_MARGIN_SECONDS,
  SESSION_AUTH_SCHEME,
  SESSION_SIG_TOLERANCE_SECONDS,
  type ServerErrorCode,
} from '../constants.js';
import { storeNonce } from '../db/queries/nonces.js';
import { getSessionWithUser, touchSession } from '../db/queries/sessions.js';
import { sendError } from '../helpers/response.js';
import { errDetail } from '../lib/logging.js';

export interface SessionContext {
  sessionId: string;
  userId: string;
  deviceId: string;
  expiresAt: Date;
}

/**
 * Raw session-auth material as received. Values are `unknown` because they
 * come either from HTTP headers (possibly string[] on duplicates) or from an
 * untyped JSON body on POST /api/sessions/verify.
 */
export interface SessionVerifyInput {
  authorization: unknown;
  nonce: unknown;
  timestamp: unknown;
  signature: unknown;
  method: string;
  /** Absolute URL of the request, including any query string. */
  url: string;
}

export type SessionVerifyResult =
  { ok: true; context: SessionContext } | { ok: false; code: ServerErrorCode };

declare module 'fastify' {
  interface FastifyRequest {
    sessionContext: SessionContext | null;
  }
}

const uuidSchema = z.uuid();

export function registerSessionAuthPlugin(app: FastifyInstance): void {
  app.decorateRequest('sessionContext', null);
}

/**
 * Verifies a per-request Ed25519 session signature and returns the session
 * context. Shared by `requireSession` (Ignoti's own protected routes) and
 * POST /api/sessions/verify (integrator backends validating forwarded headers).
 *
 * Implements DPoP-style replay prevention (RFC 9449): the client signs
 * { htm, htu, iat, jti, sessionId } where `htu` is the full request URL
 * (origin, path, and query) and `jti` is a per-request UUID. The server
 * rejects any `jti` it has seen within the tolerance window.
 */
export async function verifySessionAuth(
  input: SessionVerifyInput,
  log: FastifyBaseLogger
): Promise<SessionVerifyResult> {
  const { authorization, nonce, timestamp, signature } = input;

  if (
    typeof authorization !== 'string' ||
    typeof nonce !== 'string' ||
    typeof timestamp !== 'string' ||
    typeof signature !== 'string'
  ) {
    return { ok: false, code: ERROR_CODES.MISSING_SESSION_HEADERS };
  }

  if (!authorization.startsWith(`${SESSION_AUTH_SCHEME} `)) {
    return { ok: false, code: ERROR_CODES.INVALID_AUTHORIZATION_SCHEME };
  }

  const sessionId = authorization.slice(SESSION_AUTH_SCHEME.length + 1).trim();
  const jti = nonce.trim();
  const iat = parseInt(timestamp, 10);
  if (
    !sessionId ||
    !uuidSchema.safeParse(sessionId).success ||
    !jti ||
    !uuidSchema.safeParse(jti).success ||
    Number.isNaN(iat)
  ) {
    return { ok: false, code: ERROR_CODES.MALFORMED_SESSION_HEADERS };
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - iat) > SESSION_SIG_TOLERANCE_SECONDS) {
    return { ok: false, code: ERROR_CODES.SESSION_TIMESTAMP_OUT_OF_RANGE };
  }

  const session = await getSessionWithUser(sessionId);

  if (!session) {
    return { ok: false, code: ERROR_CODES.SESSION_NOT_FOUND };
  }

  let htu: string;
  try {
    htu = canonicalRequestUrl(input.url);
  } catch {
    return { ok: false, code: ERROR_CODES.MALFORMED_SESSION_HEADERS };
  }
  const htm = input.method.toUpperCase();
  const payload = canonicalJson({ htm, htu, iat, jti, sessionId });
  const data = Buffer.from(payload, 'utf-8');
  const sig = Buffer.from(signature, 'base64url');

  let valid: boolean;
  try {
    const pubkey = createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: session.session_public_key },
      format: 'jwk',
    });
    valid = cryptoVerify(null, data, pubkey, sig);
  } catch {
    valid = false;
  }

  if (!valid) {
    return { ok: false, code: ERROR_CODES.INVALID_SESSION_SIGNATURE };
  }

  // Classify revoked/expired only after the signature verifies, so the granular
  // state reaches only the session-key holder; a keyless caller sees invalid_signature.
  if (session.revoked_at || session.device_revoked_at) {
    return { ok: false, code: ERROR_CODES.SESSION_REVOKED };
  }
  if (session.expires_at.getTime() <= Date.now()) {
    return { ok: false, code: ERROR_CODES.SESSION_EXPIRED };
  }

  // After signature verification so only holders of the session key can write
  // nonce rows. The primary-key insert is atomic, so concurrent duplicates
  // cannot both succeed, on this instance or any other.
  //
  // The row must outlive every instant the timestamp check above still accepts
  // this iat. That check compares whole seconds, so it accepts until
  // (iat + tolerance + 1) * 1000 ms; the margin covers clock offset between
  // instances and the database clock that GC compares against.
  const expiresAt = new Date(
    (iat + SESSION_SIG_TOLERANCE_SECONDS + 1 + NONCE_RETENTION_MARGIN_SECONDS) * 1000
  );
  if (!(await storeNonce(jti, expiresAt))) {
    return { ok: false, code: ERROR_CODES.SESSION_NONCE_USED };
  }

  touchSession(sessionId).catch(err => {
    log.error({ reason: errDetail(err), sessionId }, 'touchSession failed');
  });

  return {
    ok: true,
    context: {
      sessionId,
      userId: session.user_id,
      deviceId: session.device_id,
      expiresAt: session.expires_at,
    },
  };
}

/**
 * Verifies the session signature on the incoming request and populates
 * `req.sessionContext`. Use as a `preHandler` on protected routes.
 */
export async function requireSession(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  // An absolute-form target (`GET https://other.example/x HTTP/1.1`) is not a
  // path under PUBLIC_URL.
  if (!req.url.startsWith('/')) {
    return sendError(reply, 401, ERROR_CODES.INVALID_SESSION_SIGNATURE);
  }

  const result = await verifySessionAuth(
    {
      authorization: req.headers[AUTH_HEADERS.AUTHORIZATION],
      nonce: req.headers[AUTH_HEADERS.SESSION_NONCE],
      timestamp: req.headers[AUTH_HEADERS.SESSION_TIMESTAMP],
      signature: req.headers[AUTH_HEADERS.SESSION_SIGNATURE],
      method: req.method,
      // Origin comes from PUBLIC_URL; the Host header is client-controlled.
      url: `${config.PUBLIC_URL}${req.url}`,
    },
    req.log
  );

  if (!result.ok) {
    return sendError(reply, 401, result.code);
  }

  req.sessionContext = result.context;
}
