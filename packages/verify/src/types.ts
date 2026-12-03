import type { ServerErrorCode } from '@ignoti/shared';

// Incoming headers as any Node/edge framework exposes them.
export type IncomingHeaders = Record<string, string | string[] | undefined>;

export interface IgnotiVerifierOptions {
  // Base URL of your self-hosted Ignoti server, e.g. `https://ignoti.internal:8787`.
  // Must be https, except for localhost, 127.0.0.1 and [::1].
  serverUrl: string;
  // Public base URL of your backend as clients address it, e.g. `https://api.example.com`.
  publicUrl: string;
  // The Ignoti server's INTROSPECTION_SECRET. Keep it server-side only.
  introspectionSecret: string;
  // Allow an http serverUrl on a non-loopback host. The introspection secret and
  // session identities then travel unencrypted, so only use it on a private
  // network you trust. Default: false.
  allowInsecureHttp?: boolean;
  // Abort the verification request after this many milliseconds. Default: 5000.
  timeoutMs?: number;
  // Custom fetch implementation (dependency injection for tests/edge runtimes).
  fetch?: typeof fetch;
}

export interface VerifyInput {
  // HTTP method of the request your backend received.
  method: string;
  // Path and query string of the request your backend received, starting with
  // `/`. It is resolved against `publicUrl`; a full URL throws a TypeError.
  url: string;
  // Headers of the request your backend received.
  headers: IncomingHeaders;
}

// The authenticated identity attached to a request after verification.
export interface IgnotiSession {
  sessionId: string;
  userId: string;
  deviceId: string;
  // Epoch milliseconds.
  expiresAt: number;
}

export type VerifyResult =
  | ({ valid: true } & IgnotiSession)
  | { valid: false; error: ServerErrorCode };

// The request being authenticated. `ignoti` is set after verification succeeds.
export interface AuthRequest {
  method: string;
  url: string;
  // Express keeps the unrouted URL here; preferred over `url` when present.
  originalUrl?: string;
  headers: IncomingHeaders;
  ignoti?: IgnotiSession;
}

// Structural subset of an Express `Response`.
export interface AuthResponse {
  status(code: number): { json(body: unknown): unknown };
}

// Structural subset of a Fastify `FastifyReply`.
export interface AuthReply {
  code(statusCode: number): { send(body: unknown): unknown };
}

// Express-style continuation callback.
export type NextFunction = (err?: unknown) => void;
