/**
 * Server-side session verification for integrator backends.
 *
 * The Nymity SDK signs each request with an ephemeral session key
 * (`getSessionHeaders()`). This class forwards those headers to the Nymity
 * server's introspection endpoint (POST /api/sessions/verify), which runs the
 * full check — signature, session state, timestamp window, and nonce replay —
 * and returns the authenticated identity.
 *
 * Sessions cannot be verified offline: revocation state and single-use nonces
 * live in the Nymity server. Verify each request exactly once and never cache
 * a positive result across requests.
 */

import { INTROSPECTION_SECRET_RE, NYMITY_HEADERS, SERVER_ERROR_CODES } from '@nymity/shared';

import { NymityVerifyError } from './errors.js';
import type {
  AuthReply,
  AuthRequest,
  AuthResponse,
  IncomingHeaders,
  NextFunction,
  NymityVerifierOptions,
  VerifyInput,
  VerifyResult,
} from './types.js';

const VERIFY_PATH = '/api/sessions/verify';
const DEFAULT_TIMEOUT_MS = 5_000;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

// Incoming header names, lowercased once. Node lowercases incoming headers,
// but plucking is case-insensitive anyway for non-Node runtimes.
const HEADER_KEYS = {
  authorization: NYMITY_HEADERS.AUTHORIZATION.toLowerCase(),
  nonce: NYMITY_HEADERS.SESSION_NONCE.toLowerCase(),
  timestamp: NYMITY_HEADERS.SESSION_TIMESTAMP.toLowerCase(),
  signature: NYMITY_HEADERS.SESSION_SIGNATURE.toLowerCase(),
} as const;

function pluckHeader(headers: IncomingHeaders, wantedLower: string): string | undefined {
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() === wantedLower && typeof value === 'string') {
      return value;
    }
  }
  return undefined;
}

export class NymityVerifier {
  private readonly serverUrl: string;
  private readonly publicUrl: string;
  // Runtime-private: absent from console.log and JSON.stringify output.
  readonly #introspectionSecret: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: NymityVerifierOptions) {
    let server: URL;
    try {
      server = new URL(options.serverUrl);
    } catch {
      throw new NymityVerifyError(`Invalid serverUrl: ${options.serverUrl}`);
    }
    const httpAllowed =
      server.protocol === 'http:' &&
      (LOOPBACK_HOSTS.has(server.hostname) || options.allowInsecureHttp === true);
    if (server.protocol !== 'https:' && !httpAllowed) {
      throw new NymityVerifyError(
        'serverUrl must use https (http is allowed for loopback, or with allowInsecureHttp)'
      );
    }
    try {
      new URL(options.publicUrl);
    } catch {
      throw new NymityVerifyError(`Invalid publicUrl: ${options.publicUrl}`);
    }
    if (typeof options.introspectionSecret !== 'string' || options.introspectionSecret === '') {
      throw new NymityVerifyError('introspectionSecret is required');
    }
    if (!INTROSPECTION_SECRET_RE.test(options.introspectionSecret)) {
      throw new NymityVerifyError(
        'introspectionSecret must be at least 32 characters of [A-Za-z0-9._~+/-]'
      );
    }
    this.#introspectionSecret = options.introspectionSecret;
    this.serverUrl = options.serverUrl.replace(/\/$/, '');
    this.publicUrl = options.publicUrl.replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetch ?? fetch;
  }

  /**
   * Verifies the session headers of a request your backend received.
   *
   * Returns `{ valid: true, userId, ... }` or `{ valid: false, error }`.
   * Throws `NymityVerifyError` when introspection itself fails (Nymity server
   * unreachable, timeout, or unexpected response), and `TypeError` when `url`
   * is not a path starting with `/`.
   */
  async verify(input: VerifyInput): Promise<VerifyResult> {
    if (!input.url.startsWith('/')) {
      throw new TypeError(
        'NymityVerifier.verify: url must be the path and query string, starting with "/"'
      );
    }

    const authorization = pluckHeader(input.headers, HEADER_KEYS.authorization);
    const nonce = pluckHeader(input.headers, HEADER_KEYS.nonce);
    const timestamp = pluckHeader(input.headers, HEADER_KEYS.timestamp);
    const signature = pluckHeader(input.headers, HEADER_KEYS.signature);

    // Fast path: unauthenticated requests skip the network round-trip.
    if (!authorization || !nonce || !timestamp || !signature) {
      return { valid: false, error: SERVER_ERROR_CODES.MISSING_SESSION_HEADERS };
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.serverUrl}${VERIFY_PATH}`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.#introspectionSecret}`,
        },
        body: JSON.stringify({
          method: input.method,
          url: `${this.publicUrl}${input.url}`,
          authorization,
          nonce,
          timestamp,
          signature,
        }),
        signal: controller.signal,
      });
    } catch (err) {
      throw new NymityVerifyError('Nymity session verification request failed', undefined, err);
    } finally {
      clearTimeout(timeoutId);
    }

    if (!response.ok) {
      throw new NymityVerifyError(
        `Nymity session verification returned HTTP ${response.status}`,
        response.status
      );
    }

    try {
      return (await response.json()) as VerifyResult;
    } catch (err) {
      throw new NymityVerifyError(
        'Nymity session verification returned malformed JSON',
        response.status,
        err
      );
    }
  }

  /**
   * Verifies a request received by a framework. An absolute-form request
   * target (`GET https://other.example/x HTTP/1.1`) is sent by the client, so
   * it is an invalid request, not a programming error.
   */
  private verifyIncoming(
    method: string,
    url: string,
    headers: IncomingHeaders
  ): Promise<VerifyResult> {
    if (!url.startsWith('/')) {
      return Promise.resolve({
        valid: false,
        error: SERVER_ERROR_CODES.INVALID_SESSION_SIGNATURE,
      });
    }
    return this.verify({ method, url, headers });
  }

  /**
   * Express-style middleware. On success, attaches the session to
   * `req.nymity` and calls `next()`. On an invalid session, responds
   * 401 `{ error }`. On introspection failure, forwards the error to `next`.
   *
   *   app.use('/api', verifier.expressMiddleware());
   *   app.get('/api/feed', (req, res) => res.json({ userId: req.nymity.userId }));
   */
  expressMiddleware(): (req: AuthRequest, res: AuthResponse, next: NextFunction) => void {
    return (req, res, next) => {
      this.verifyIncoming(req.method, req.originalUrl ?? req.url, req.headers)
        .then(result => {
          if (!result.valid) {
            res.status(401).json({ error: result.error });
            return;
          }
          const { valid: _valid, ...session } = result;
          req.nymity = session;
          next();
        })
        .catch(next);
    };
  }

  /**
   * Fastify preHandler. On success, attaches the session to `req.nymity`;
   * on an invalid session, replies 401 `{ error }`. Introspection failures
   * propagate to Fastify's error handler.
   *
   *   app.get('/feed', { preHandler: [verifier.fastifyPreHandler()] }, handler);
   */
  fastifyPreHandler(): (req: AuthRequest, reply: AuthReply) => Promise<unknown> {
    return async (req, reply) => {
      const result = await this.verifyIncoming(req.method, req.url, req.headers);
      if (!result.valid) {
        reply.code(401).send({ error: result.error });
        return reply;
      }
      const { valid: _valid, ...session } = result;
      req.nymity = session;
    };
  }
}
