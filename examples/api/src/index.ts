/**
 * Example integrator backend.
 *
 * This is what "your backend" looks like in the Nymity docs: a plain Fastify
 * app whose protected routes are guarded by @nymity/verify. The demo SPA
 * signs a request with nymity.getSessionHeaders() and calls /api/my-app/feed;
 * the preHandler forwards the headers to the Nymity server for verification
 * and attaches the authenticated identity to req.nymity.
 *
 * Run alongside the Nymity server and demo:
 *   INTROSPECTION_SECRET=<the server's value> pnpm dev:api
 *   (listens on :8788, expects Nymity on :8787)
 */

import cors from '@fastify/cors';
import { type NymitySession, NymityVerifier } from '@nymity/verify';
import Fastify from 'fastify';

declare module 'fastify' {
  interface FastifyRequest {
    nymity?: NymitySession;
  }
}

const NYMITY_URL = process.env.NYMITY_URL ?? 'http://localhost:8787';
const DEMO_ORIGIN = process.env.DEMO_ORIGIN ?? 'http://localhost:5173';
const PORT = Number(process.env.PORT ?? 8788);
const PUBLIC_URL = process.env.PUBLIC_URL ?? `http://localhost:${PORT}`;

const INTROSPECTION_SECRET = process.env.INTROSPECTION_SECRET ?? '';

const verifier = new NymityVerifier({
  serverUrl: NYMITY_URL,
  publicUrl: PUBLIC_URL,
  introspectionSecret: INTROSPECTION_SECRET,
});
const requireNymity = verifier.fastifyPreHandler();

const app = Fastify({ logger: true });

await app.register(cors, {
  origin: DEMO_ORIGIN,
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Nymity-Nonce',
    'X-Nymity-Signature',
    'X-Nymity-Timestamp',
  ],
});

app.get('/api/my-app/feed', { preHandler: [requireNymity] }, async req => {
  // requireNymity replied 401 already if verification failed
  const { userId, deviceId, sessionId, expiresAt } = req.nymity as NymitySession;
  return {
    verifiedBy: '@nymity/verify -> POST /api/sessions/verify',
    session: { userId, deviceId, sessionId, expiresAt },
    feed: [
      { id: 1, text: 'This response came from the example backend, not the Nymity server.' },
      { id: 2, text: 'It verified your signed headers without ever seeing your keys.' },
    ],
  };
});

await app.listen({ port: PORT, host: '0.0.0.0' });
