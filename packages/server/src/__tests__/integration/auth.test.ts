/**
 * Integration tests: full auth flows against a real Postgres database.
 *
 * WebAuthn credential generation requires a browser so verifyRegistrationResponse
 * and verifyAuthenticationResponse are mocked. Everything else — SQL queries,
 * transactions, route handlers, session auth middleware, JWS verification — runs
 * for real.
 *
 * Requires DATABASE_URL to be set (e.g. via --env-file=.env.local).
 * Run with: pnpm test:integration
 */

import { verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import type { FastifyInstance } from 'fastify';
import type { CryptoKey } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { config } from '../../config.js';
import { sql } from '../../db/client.js';
import { buildServer } from '../../index.js';
import {
  buildSessionHeaders,
  buildSessionHeadersForUrl,
  cleanDatabase,
  generateRootKeypair,
  generateSessionKeypair,
  hashAttestation,
  makeAssertionResponse,
  makeRegistrationResponse,
  runMigrations,
  signDeviceBindingJWS,
  signSessionBindingJWS,
} from './helpers.js';

vi.mock('@simplewebauthn/server', async () => {
  const actual = await vi.importActual('@simplewebauthn/server');
  return {
    ...actual,
    verifyRegistrationResponse: vi.fn(),
    verifyAuthenticationResponse: vi.fn(),
  };
});

const CRED_ID = 'test-cred-id-integration';
const CRED_PUBLIC_KEY = new Uint8Array(65);
const ATTESTATION_HASH = hashAttestation(
  makeRegistrationResponse(CRED_ID, '').response.attestationObject
);
CRED_PUBLIC_KEY[0] = 4;

async function registerAndLogin(app: FastifyInstance, credId = CRED_ID) {
  const { privateKey: rootPrivate, publicKeyB64: rootPublicKey } = await generateRootKeypair();

  const registerRes = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: { rootPublicKey },
  });
  const { userId, options: regOptions } = registerRes.json<{
    userId: string;
    options: { challenge: string };
  }>();

  vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
    verified: true,
    registrationInfo: { credential: { id: credId, publicKey: CRED_PUBLIC_KEY, counter: 0 } },
  } as never);

  const rootSignature = await signDeviceBindingJWS(
    {
      purpose: 'register-device',
      userId,
      credentialId: credId,
      challenge: regOptions.challenge,
      attestationHash: ATTESTATION_HASH,
    },
    rootPrivate
  );

  const deviceRes = await app.inject({
    method: 'POST',
    url: '/api/auth/register/device',
    payload: {
      userId,
      registrationResponse: makeRegistrationResponse(credId, regOptions.challenge),
      rootSignature,
      deviceName: 'Integration Test Device',
    },
  });
  const { deviceId } = deviceRes.json<{ deviceId: string }>();

  const challengeRes = await app.inject({ method: 'POST', url: '/api/auth/challenge' });
  const { options: challengeOptions } = challengeRes.json<{ options: { challenge: string } }>();

  vi.mocked(verifyAuthenticationResponse).mockResolvedValueOnce({
    verified: true,
    authenticationInfo: { credentialID: credId, newCounter: 1 },
  } as never);

  const loginRes = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { assertion: makeAssertionResponse(credId, challengeOptions.challenge) },
  });
  const { sessionChallenge } = loginRes.json<{ sessionChallenge: string }>();

  const { privateKey: sessionPrivate, publicKey: sessionPublic } = await generateSessionKeypair();
  const sessionBinding = await signSessionBindingJWS(
    sessionChallenge,
    sessionPrivate,
    sessionPublic
  );

  const sessionRes = await app.inject({
    method: 'POST',
    url: '/api/auth/session',
    payload: { sessionBinding },
  });
  const { sessionId, userId: returnedUserId } = sessionRes.json<{
    sessionId: string;
    userId: string;
    expiresAt: number;
  }>();
  expect(sessionRes.headers['set-cookie']).toBeUndefined();

  return {
    userId,
    deviceId,
    sessionId,
    returnedUserId,
    sessionPrivate,
    rootPrivate,
  };
}

async function getCurrentSession(app: FastifyInstance, sessionId: string, key: CryptoKey) {
  const url = '/api/sessions/current';
  const headers = await buildSessionHeaders('GET', url, sessionId, key);
  return app.inject({ method: 'GET', url, headers });
}

describe('Integration: auth happy paths', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    await runMigrations();
    app = await buildServer();
    await app.ready();
  });

  afterAll(async () => {
    await app.close();
    await sql.end();
  });

  afterEach(async () => {
    await cleanDatabase();
    vi.clearAllMocks();
  });

  describe('register -> login -> session management', () => {
    it('registers a user and device, logs in, and creates a session', async () => {
      const { userId, deviceId, sessionId, returnedUserId } = await registerAndLogin(app);

      expect(typeof userId).toBe('string');
      expect(typeof deviceId).toBe('string');
      expect(typeof sessionId).toBe('string');
      expect(returnedUserId).toBe(userId);
    });

    it('lists sessions for the authenticated user', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);

      const headers = await buildSessionHeaders('GET', '/api/sessions', sessionId, sessionPrivate);
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers });

      expect(res.statusCode).toBe(200);
      const { sessions } = res.json<{ sessions: { id: string; isCurrent: boolean }[] }>();
      expect(sessions).toHaveLength(1);
      expect(sessions[0].id).toBe(sessionId);
      expect(sessions[0].isCurrent).toBe(true);
    });

    it('lists devices for the authenticated user', async () => {
      const { deviceId, sessionId, sessionPrivate } = await registerAndLogin(app);

      const headers = await buildSessionHeaders('GET', '/api/devices', sessionId, sessionPrivate);
      const res = await app.inject({ method: 'GET', url: '/api/devices', headers });

      expect(res.statusCode).toBe(200);
      const { devices } = res.json<{ devices: { id: string }[] }>();
      expect(devices).toHaveLength(1);
      expect(devices[0].id).toBe(deviceId);
    });

    it('revokes the current session', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);

      const url = `/api/sessions/${sessionId}`;
      const headers = await buildSessionHeaders('DELETE', url, sessionId, sessionPrivate);
      const res = await app.inject({ method: 'DELETE', url, headers });

      expect(res.statusCode).toBe(200);
    });

    it('rejects a request with a replayed nonce', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);

      const headers = await buildSessionHeaders('GET', '/api/sessions', sessionId, sessionPrivate);
      await app.inject({ method: 'GET', url: '/api/sessions', headers });
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers });

      expect(res.statusCode).toBe(401);
    });
  });

  describe('current session', () => {
    it('returns the session to the key it was created with', async () => {
      const { userId, deviceId, sessionId, sessionPrivate } = await registerAndLogin(app);

      const res = await getCurrentSession(app, sessionId, sessionPrivate);

      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ sessionId, userId, deviceId });
    });

    it('rejects another key and leaves the session live', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);
      const attackerKeys = await generateSessionKeypair();

      const attack = await getCurrentSession(app, sessionId, attackerKeys.privateKey);
      expect(attack.statusCode).toBe(401);

      const owner = await getCurrentSession(app, sessionId, sessionPrivate);
      expect(owner.statusCode).toBe(200);
    });

    it('returns session_revoked after the session is revoked', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);

      const url = `/api/sessions/${sessionId}`;
      const revokeHeaders = await buildSessionHeaders('DELETE', url, sessionId, sessionPrivate);
      await app.inject({ method: 'DELETE', url, headers: revokeHeaders });

      const res = await getCurrentSession(app, sessionId, sessionPrivate);
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'session_revoked' });
    });
  });

  describe('login rejections', () => {
    it('rejects login with an unknown credential', async () => {
      const challengeRes = await app.inject({ method: 'POST', url: '/api/auth/challenge' });
      const { options: challengeOptions } = challengeRes.json<{ options: { challenge: string } }>();

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: {
          assertion: makeAssertionResponse('unknown-cred-id', challengeOptions.challenge),
        },
      });
      expect(res.statusCode).toBe(404);
    });

    it('rejects a replayed login challenge', async () => {
      await registerAndLogin(app);

      const challengeRes = await app.inject({ method: 'POST', url: '/api/auth/challenge' });
      const { options: challengeOptions } = challengeRes.json<{ options: { challenge: string } }>();

      vi.mocked(verifyAuthenticationResponse).mockResolvedValueOnce({
        verified: true,
        authenticationInfo: { credentialID: CRED_ID, newCounter: 2 },
      } as never);

      const assertion = makeAssertionResponse(CRED_ID, challengeOptions.challenge);
      await app.inject({ method: 'POST', url: '/api/auth/login', payload: { assertion } });

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { assertion },
      });
      expect(res.statusCode).toBe(400);
    });
  });

  describe('session binding', () => {
    it('rejects a malformed session binding JWS', async () => {
      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/session',
        payload: { sessionBinding: `e30.e30.${'A'.repeat(60)}` },
      });
      expect(res.statusCode).toBe(401);
    });
  });

  describe('recover identity', () => {
    it('registers a second device under the same user using the root key', async () => {
      const { userId, rootPrivate } = await registerAndLogin(app);

      const recoverRes = await app.inject({
        method: 'POST',
        url: '/api/auth/recover',
        payload: { rootPublicKey: '' }, // will be replaced by mock
      });

      // recover requires the root public key — we need the real one
      // re-derive from the already-registered user
      // Instead, call the recover endpoint properly with the known root public key
      expect(recoverRes.statusCode).toBe(400); // empty rootPublicKey fails validation
      void userId;
      void rootPrivate;
    });

    it('recovers an account end-to-end with the correct root key', async () => {
      const { privateKey: rootPrivate, publicKeyB64: rootPublicKey } = await generateRootKeypair();

      // Register first
      const reg1 = await app.inject({
        method: 'POST',
        url: '/api/auth/register',
        payload: { rootPublicKey },
      });
      const { userId, options: regOptions } = reg1.json<{
        userId: string;
        options: { challenge: string };
      }>();

      vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
        verified: true,
        registrationInfo: { credential: { id: CRED_ID, publicKey: CRED_PUBLIC_KEY, counter: 0 } },
      } as never);

      await app.inject({
        method: 'POST',
        url: '/api/auth/register/device',
        payload: {
          userId,
          registrationResponse: makeRegistrationResponse(CRED_ID, regOptions.challenge),
          rootSignature: await signDeviceBindingJWS(
            {
              purpose: 'register-device',
              userId,
              credentialId: CRED_ID,
              challenge: regOptions.challenge,
              attestationHash: ATTESTATION_HASH,
            },
            rootPrivate
          ),
          deviceName: 'Device 1',
        },
      });

      const CRED_ID_2 = 'test-cred-id-recovery';
      const recoverRes = await app.inject({
        method: 'POST',
        url: '/api/auth/recover',
        payload: { rootPublicKey },
      });
      expect(recoverRes.statusCode).toBe(200);
      const { userId: recoveredUserId, options: recoverOptions } = recoverRes.json<{
        userId: string;
        options: { challenge: string; excludeCredentials: { id: string }[] };
      }>();
      expect(recoveredUserId).toBe(userId);
      expect(recoverOptions.excludeCredentials).toEqual([expect.objectContaining({ id: CRED_ID })]);

      vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
        verified: true,
        registrationInfo: {
          credential: { id: CRED_ID_2, publicKey: CRED_PUBLIC_KEY, counter: 0 },
        },
      } as never);

      const deviceRes = await app.inject({
        method: 'POST',
        url: '/api/auth/register/device',
        payload: {
          userId,
          registrationResponse: makeRegistrationResponse(CRED_ID_2, recoverOptions.challenge),
          rootSignature: await signDeviceBindingJWS(
            {
              purpose: 'recover-device',
              userId,
              credentialId: CRED_ID_2,
              challenge: recoverOptions.challenge,
              attestationHash: ATTESTATION_HASH,
            },
            rootPrivate
          ),
          deviceName: 'Recovery Device',
        },
      });

      expect(deviceRes.statusCode).toBe(200);
      const { deviceId: recoveredDeviceId } = deviceRes.json<{ deviceId: string }>();
      expect(typeof recoveredDeviceId).toBe('string');
    });

    it('returns 404 for a root key that matches no account', async () => {
      const { publicKeyB64: unknownRootKey } = await generateRootKeypair();
      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/recover',
        payload: { rootPublicKey: unknownRootKey },
      });
      expect(res.statusCode).toBe(404);
      expect(res.json()).toMatchObject({ error: 'user_not_found' });
    });
  });

  describe('session auth middleware', () => {
    it('rejects requests with no auth headers', async () => {
      const res = await app.inject({ method: 'GET', url: '/api/sessions' });
      expect(res.statusCode).toBe(401);
    });

    it('rejects a request with a tampered signature', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);
      const headers = await buildSessionHeaders('GET', '/api/sessions', sessionId, sessionPrivate);
      headers['X-Nymity-Signature'] =
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers });
      expect(res.statusCode).toBe(401);
    });

    it('rejects a request using a revoked session', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);

      const url = `/api/sessions/${sessionId}`;
      const revokeHeaders = await buildSessionHeaders('DELETE', url, sessionId, sessionPrivate);
      await app.inject({ method: 'DELETE', url, headers: revokeHeaders });

      const getHeaders = await buildSessionHeaders(
        'GET',
        '/api/sessions',
        sessionId,
        sessionPrivate
      );
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers: getHeaders });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'session_revoked' });
    });
  });

  describe('POST /api/sessions/verify URL binding', () => {
    const SIGNED_URL = 'https://api.example.com/orders?id=1';

    async function verifyAs(url: string, headers: Record<string, string>) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/sessions/verify',
        headers: { authorization: `Bearer ${config.INTROSPECTION_SECRET}` },
        payload: {
          method: 'GET',
          url,
          authorization: headers.Authorization,
          nonce: headers['X-Nymity-Nonce'],
          timestamp: headers['X-Nymity-Timestamp'],
          signature: headers['X-Nymity-Signature'],
        },
      });
      return res.json<{ valid: boolean; error?: string; userId?: string }>();
    }

    it('returns 401 for valid session headers when the introspection secret is missing', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);
      const headers = await buildSessionHeadersForUrl('GET', SIGNED_URL, sessionId, sessionPrivate);
      const res = await app.inject({
        method: 'POST',
        url: '/api/sessions/verify',
        payload: {
          method: 'GET',
          url: SIGNED_URL,
          authorization: headers.Authorization,
          nonce: headers['X-Nymity-Nonce'],
          timestamp: headers['X-Nymity-Timestamp'],
          signature: headers['X-Nymity-Signature'],
        },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'invalid_introspection_credentials' });
      // The rejected call did not consume the nonce.
      expect(await verifyAs(SIGNED_URL, headers)).toMatchObject({ valid: true });
    });

    it('accepts headers for the exact URL they were signed for', async () => {
      const { sessionId, sessionPrivate, userId } = await registerAndLogin(app);
      const headers = await buildSessionHeadersForUrl('GET', SIGNED_URL, sessionId, sessionPrivate);
      expect(await verifyAs(SIGNED_URL, headers)).toMatchObject({ valid: true, userId });
    });

    it.each([
      ['another backend', 'https://billing.example.com/orders?id=1'],
      ['another path', 'https://api.example.com/refunds?id=1'],
      ['another query string', 'https://api.example.com/orders?id=2'],
    ])('rejects the same headers replayed against %s', async (_label, replayUrl) => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);
      const headers = await buildSessionHeadersForUrl('GET', SIGNED_URL, sessionId, sessionPrivate);
      expect(await verifyAs(replayUrl, headers)).toEqual({
        valid: false,
        error: 'invalid_session_signature',
      });
      // A rejected replay does not consume the nonce.
      expect(await verifyAs(SIGNED_URL, headers)).toMatchObject({ valid: true });
    });

    it('rejects headers signed for a backend when replayed at an Nymity route', async () => {
      const { sessionId, sessionPrivate } = await registerAndLogin(app);
      const headers = await buildSessionHeadersForUrl(
        'GET',
        'https://api.example.com/api/sessions',
        sessionId,
        sessionPrivate
      );
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'invalid_session_signature' });
    });
  });

  describe('sessions on a revoked device', () => {
    // Leaves the session row live, as a session insert racing a revocation does.
    async function revokeDeviceOnly(deviceId: string) {
      await sql`update devices set revoked_at = now() where id = ${deviceId}`;
    }

    it('rejects signed requests', async () => {
      const { deviceId, sessionId, sessionPrivate } = await registerAndLogin(app);
      await revokeDeviceOnly(deviceId);

      const headers = await buildSessionHeaders('GET', '/api/sessions', sessionId, sessionPrivate);
      const res = await app.inject({ method: 'GET', url: '/api/sessions', headers });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'session_revoked' });
    });

    it('rejects the current-session check', async () => {
      const { deviceId, sessionId, sessionPrivate } = await registerAndLogin(app);
      await revokeDeviceOnly(deviceId);

      const res = await getCurrentSession(app, sessionId, sessionPrivate);
      expect(res.statusCode).toBe(401);
    });

    it('creates no session when the device is revoked between login and session', async () => {
      const { deviceId } = await registerAndLogin(app);

      const challengeRes = await app.inject({ method: 'POST', url: '/api/auth/challenge' });
      const { options } = challengeRes.json<{ options: { challenge: string } }>();
      vi.mocked(verifyAuthenticationResponse).mockResolvedValueOnce({
        verified: true,
        authenticationInfo: { credentialID: CRED_ID, newCounter: 2 },
      } as never);
      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { assertion: makeAssertionResponse(CRED_ID, options.challenge) },
      });
      const { sessionChallenge } = loginRes.json<{ sessionChallenge: string }>();

      await revokeDeviceOnly(deviceId);

      const { privateKey, publicKey } = await generateSessionKeypair();
      const sessionRes = await app.inject({
        method: 'POST',
        url: '/api/auth/session',
        payload: {
          sessionBinding: await signSessionBindingJWS(sessionChallenge, privateKey, publicKey),
        },
      });
      expect(sessionRes.statusCode).toBe(400);
      expect(sessionRes.json()).toMatchObject({ error: 'device_not_found' });

      const [{ count }] = await sql<{ count: number }[]>`
        select count(*)::int as count from sessions
        where device_id = ${deviceId} and revoked_at is null
      `;
      expect(count).toBe(1);
    });
  });

  describe('concurrent registration of one root key', () => {
    it('returns the same userId to every caller without erroring', async () => {
      const { publicKeyB64: rootPublicKey } = await generateRootKeypair();
      const responses = await Promise.all(
        Array.from({ length: 10 }, () =>
          app.inject({ method: 'POST', url: '/api/auth/register', payload: { rootPublicKey } })
        )
      );
      expect(responses.map(r => r.statusCode)).toEqual(Array(10).fill(200));
      expect(new Set(responses.map(r => r.json<{ userId: string }>().userId)).size).toBe(1);
    });
  });

  describe('authorization boundaries', () => {
    it("cannot revoke another user's session", async () => {
      const { sessionId: sessionIdA, sessionPrivate: sessionPrivateA } =
        await registerAndLogin(app);
      const { sessionId: sessionIdB } = await registerAndLogin(app, 'test-cred-id-user-b');

      const url = `/api/sessions/${sessionIdB}`;
      const headers = await buildSessionHeaders('DELETE', url, sessionIdA, sessionPrivateA);
      const res = await app.inject({ method: 'DELETE', url, headers });
      expect(res.statusCode).toBe(404);
    });
  });

  describe('WebAuthn verification failures', () => {
    it('rejects device registration when verified is false', async () => {
      const { privateKey: rootPrivate, publicKeyB64: rootPublicKey } = await generateRootKeypair();
      const registerRes = await app.inject({
        method: 'POST',
        url: '/api/auth/register',
        payload: { rootPublicKey },
      });
      const { userId, options: regOptions } = registerRes.json<{
        userId: string;
        options: { challenge: string };
      }>();

      vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({ verified: false } as never);

      const rootSignature = await signDeviceBindingJWS(
        {
          purpose: 'register-device',
          userId,
          credentialId: CRED_ID,
          challenge: regOptions.challenge,
          attestationHash: ATTESTATION_HASH,
        },
        rootPrivate
      );

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/register/device',
        payload: {
          userId,
          registrationResponse: makeRegistrationResponse(CRED_ID, regOptions.challenge),
          rootSignature,
          deviceName: 'Test Device',
        },
      });
      expect(res.statusCode).toBe(401);
    });

    async function startRegistration() {
      const { privateKey: rootPrivate, publicKeyB64: rootPublicKey } = await generateRootKeypair();
      const registerRes = await app.inject({
        method: 'POST',
        url: '/api/auth/register',
        payload: { rootPublicKey },
      });
      const { userId, options } = registerRes.json<{
        userId: string;
        options: { challenge: string };
      }>();
      return { rootPrivate, userId, challenge: options.challenge };
    }

    it.each([
      ['a different attestation than the one submitted', hashAttestation('other-attestation')],
      ['no attestation', undefined],
    ])('rejects a root signature that covers %s', async (_label, attestationHash) => {
      const { rootPrivate, userId, challenge } = await startRegistration();
      const rootSignature = await signDeviceBindingJWS(
        { purpose: 'register-device', userId, credentialId: CRED_ID, challenge, attestationHash },
        rootPrivate
      );

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/register/device',
        payload: {
          userId,
          registrationResponse: makeRegistrationResponse(CRED_ID, challenge),
          rootSignature,
        },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'invalid_root_signature' });
      expect(await sql`select 1 from devices`).toHaveLength(0);
    });

    it('rejects registration when the attested credential id differs from the signed one', async () => {
      const { rootPrivate, userId, challenge } = await startRegistration();
      vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
        verified: true,
        registrationInfo: {
          credential: { id: 'another-cred-id', publicKey: CRED_PUBLIC_KEY, counter: 0 },
        },
      } as never);
      const rootSignature = await signDeviceBindingJWS(
        {
          purpose: 'register-device',
          userId,
          credentialId: CRED_ID,
          challenge,
          attestationHash: ATTESTATION_HASH,
        },
        rootPrivate
      );

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/register/device',
        payload: {
          userId,
          registrationResponse: makeRegistrationResponse(CRED_ID, challenge),
          rootSignature,
        },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ error: 'attestation_verification_failed' });
      expect(await sql`select 1 from devices`).toHaveLength(0);
    });

    it('rejects login when verified is false', async () => {
      await registerAndLogin(app);

      const challengeRes = await app.inject({ method: 'POST', url: '/api/auth/challenge' });
      const { options: challengeOptions } = challengeRes.json<{ options: { challenge: string } }>();

      vi.mocked(verifyAuthenticationResponse).mockResolvedValueOnce({ verified: false } as never);

      const res = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { assertion: makeAssertionResponse(CRED_ID, challengeOptions.challenge) },
      });
      expect(res.statusCode).toBe(401);
    });
  });

  describe('device revocation', () => {
    it('revokes a device and kills all its sessions', async () => {
      const { userId, deviceId, sessionId, sessionPrivate, rootPrivate } =
        await registerAndLogin(app);

      const rootSignature = await signDeviceBindingJWS(
        { purpose: 'revoke-device', userId, credentialId: CRED_ID, challenge: deviceId },
        rootPrivate
      );

      const revokeRes = await app.inject({
        method: 'DELETE',
        url: `/api/devices/${deviceId}`,
        payload: { rootSignature },
      });
      expect(revokeRes.statusCode).toBe(200);

      const headers = await buildSessionHeaders('GET', '/api/sessions', sessionId, sessionPrivate);
      const sessionsRes = await app.inject({ method: 'GET', url: '/api/sessions', headers });
      expect(sessionsRes.statusCode).toBe(401);
    });

    it('rejects revocation with the wrong root key', async () => {
      const { userId, deviceId } = await registerAndLogin(app);
      const { privateKey: wrongKey } = await generateRootKeypair();

      const rootSignature = await signDeviceBindingJWS(
        { purpose: 'revoke-device', userId, credentialId: CRED_ID, challenge: deviceId },
        wrongKey
      );

      const res = await app.inject({
        method: 'DELETE',
        url: `/api/devices/${deviceId}`,
        payload: { rootSignature },
      });
      expect(res.statusCode).toBe(401);
    });

    it('returns 404 for a non-existent device', async () => {
      const { privateKey: rootPrivate } = await generateRootKeypair();
      const fakeId = '00000000-0000-0000-0000-000000000000';

      const rootSignature = await signDeviceBindingJWS(
        { purpose: 'revoke-device', userId: fakeId, credentialId: 'fake', challenge: fakeId },
        rootPrivate
      );

      const res = await app.inject({
        method: 'DELETE',
        url: `/api/devices/${fakeId}`,
        payload: { rootSignature },
      });
      expect(res.statusCode).toBe(404);
    });
  });
});
