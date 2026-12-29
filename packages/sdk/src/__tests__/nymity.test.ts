import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ErrorCodes, NymityError } from '@/core/errors.ts';
import { Nymity } from '@/nymity.ts';

const SESSION_1 = '00000000-0000-4000-8000-00000000000a';
const OTHER_SESSION = '00000000-0000-4000-8000-00000000000b';
const DEVICE_1 = '00000000-0000-4000-8000-00000000000d';
const DEVICE_2 = '00000000-0000-4000-8000-00000000000e';

const {
  mockGenerateMnemonic,
  mockDeriveRootKeys,
  mockGenerateSessionKeypair,
  mockToBase64,
  mockBufferToBase64Url,
  mockBase64UrlToBuffer,
} = vi.hoisted(() => ({
  mockGenerateMnemonic: vi.fn(),
  mockDeriveRootKeys: vi.fn(),
  mockGenerateSessionKeypair: vi.fn(),
  mockToBase64: vi.fn(),
  mockBufferToBase64Url: vi.fn(),
  mockBase64UrlToBuffer: vi.fn(),
}));

const { mockIsWebAuthnSupported, mockCreatePasskey, mockGetPasskeyAssertion } = vi.hoisted(() => ({
  mockIsWebAuthnSupported: vi.fn(),
  mockCreatePasskey: vi.fn(),
  mockGetPasskeyAssertion: vi.fn(),
}));

const { mockSignDeviceBindingJWS } = vi.hoisted(() => ({ mockSignDeviceBindingJWS: vi.fn() }));

const onUnauthorizedRef = vi.hoisted(() => ({
  current: undefined as ((sessionId: string) => Promise<void>) | undefined,
}));
vi.mock('@/api/root-jws.ts', () => ({ signDeviceBindingJWS: mockSignDeviceBindingJWS }));

const { mockSignSessionBindingJWS } = vi.hoisted(() => ({
  mockSignSessionBindingJWS: vi.fn(),
}));
vi.mock('@/api/session-jws.ts', () => ({ signSessionBindingJWS: mockSignSessionBindingJWS }));

const { mockCreateKeyStore, mockKeyStoreLoad, mockKeyStoreSave, mockKeyStoreClear } = vi.hoisted(
  () => ({
    mockCreateKeyStore: vi.fn(),
    mockKeyStoreLoad: vi.fn(),
    mockKeyStoreSave: vi.fn(),
    mockKeyStoreClear: vi.fn(),
  })
);
vi.mock('@/core/session-key-store.ts', () => ({ createSessionKeyStore: mockCreateKeyStore }));

const {
  mockApiClientSignRequest,
  mockRegisterUser,
  mockRegisterDevice,
  mockRequestChallenge,
  mockLogin,
  mockCreateSession,
  mockGetCurrentSession,
  mockRecoverAccount,
  mockGetDevices,
  mockRevokeDevice,
  mockGetSessions,
  mockRevokeSession,
  mockRevokeAllSessions,
} = vi.hoisted(() => ({
  mockApiClientSignRequest: vi.fn(),
  mockRegisterUser: vi.fn(),
  mockRegisterDevice: vi.fn(),
  mockRequestChallenge: vi.fn(),
  mockLogin: vi.fn(),
  mockCreateSession: vi.fn(),
  mockGetCurrentSession: vi.fn(),
  mockRecoverAccount: vi.fn(),
  mockGetDevices: vi.fn(),
  mockRevokeDevice: vi.fn(),
  mockGetSessions: vi.fn(),
  mockRevokeSession: vi.fn(),
  mockRevokeAllSessions: vi.fn(),
}));

vi.mock('@/core/crypto.ts', () => ({
  generateMnemonic: mockGenerateMnemonic,
  deriveRootKeysFromMnemonic: mockDeriveRootKeys,
  generateSessionSigningKeypair: mockGenerateSessionKeypair,
  sha256Base64Url: async (value: string) => `sha256(${value})`,
  toBase64: mockToBase64,
  bufferToBase64Url: mockBufferToBase64Url,
  base64UrlToBuffer: mockBase64UrlToBuffer,
}));

vi.mock('@/auth/passkey.ts', () => ({
  isWebAuthnSupported: mockIsWebAuthnSupported,
  createPasskey: mockCreatePasskey,
  getPasskeyAssertion: mockGetPasskeyAssertion,
}));

vi.mock('@/api/client.ts', () => {
  class ApiClient {
    auth = {
      registerUser: mockRegisterUser,
      registerDevice: mockRegisterDevice,
      requestChallenge: mockRequestChallenge,
      login: mockLogin,
      createSession: mockCreateSession,
      recoverAccount: mockRecoverAccount,
    };
    devices = {
      getDevices: mockGetDevices,
      revokeDevice: mockRevokeDevice,
    };
    sessions = {
      getSessions: mockGetSessions,
      getCurrentSession: mockGetCurrentSession,
      revokeSession: mockRevokeSession,
      revokeAllSessions: mockRevokeAllSessions,
    };
    static signRequest = mockApiClientSignRequest;
    static verifyRequest = vi.fn();
  }
  return {
    ApiClient,
    createApiClient: (opts: { onUnauthorized?: (sessionId: string) => Promise<void> }) => {
      onUnauthorizedRef.current = opts.onUnauthorized;
      return new ApiClient();
    },
  };
});

const ROOT_PRIVATE_KEY = {} as unknown as CryptoKey;
const ROOT_PUBLIC_KEY = new Uint8Array(32).fill(2);
const SESSION_PRIVATE_KEY = new Uint8Array(32).fill(3);
const SESSION_PUBLIC_KEY = new Uint8Array(32).fill(4);

function makeRootKeySet() {
  return { signing: { privateKey: ROOT_PRIVATE_KEY, publicKey: ROOT_PUBLIC_KEY } };
}

function makePasskeyResponse() {
  return {
    id: 'cred-id',
    rawId: 'rawId-b64',
    type: 'public-key' as const,
    clientExtensionResults: {},
    response: { clientDataJSON: 'cdj', attestationObject: 'ao' },
  };
}

function makeOptions(overrides: Record<string, unknown> = {}) {
  return {
    challenge: 'Y2hhbGxlbmdl',
    user: { id: 'dXNlcg', name: 'alice', displayName: 'Alice' },
    rp: { name: 'Test' },
    pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
    ...overrides,
  };
}

function storedSession(sessionId = SESSION_1) {
  return { sessionId, privateKey: SESSION_PRIVATE_KEY, publicKey: SESSION_PUBLIC_KEY };
}

function currentSessionResponse(sessionId = SESSION_1) {
  return { sessionId, userId: 'user-1', deviceId: DEVICE_1, expiresAt: Date.now() + 3_600_000 };
}

function unauthorized() {
  return new NymityError('session_revoked', ErrorCodes.API_ERROR, undefined, 401);
}

function sdk() {
  return new Nymity({ backendUrl: 'http://localhost' });
}

function initializedSdk() {
  const g = sdk();
  g.init();
  return g;
}

function stubCreateIdentityMocks(registerUserOptions = makeOptions()) {
  mockIsWebAuthnSupported.mockReturnValue(true);
  mockGenerateMnemonic.mockReturnValue('word '.repeat(12).trim().split(' '));
  mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
  mockRegisterUser.mockResolvedValue({ userId: 'user-1', options: registerUserOptions });
  mockCreatePasskey.mockResolvedValue(makePasskeyResponse());
  mockRegisterDevice.mockResolvedValue({ deviceId: DEVICE_1, credentialId: 'cred-id' });
}

function stubLoginMocks(
  opts: { expiresAt?: number; challengeOptions?: ReturnType<typeof makeOptions> } = {}
) {
  const expiresAt = opts.expiresAt ?? Date.now() + 3_600_000;
  mockRequestChallenge.mockResolvedValue({ options: opts.challengeOptions ?? makeOptions() });
  mockGetPasskeyAssertion.mockResolvedValue({ id: 'cred', type: 'public-key' });
  mockLogin.mockResolvedValue({ sessionChallenge: 'ch', deviceId: DEVICE_1 });
  mockGenerateSessionKeypair.mockResolvedValue({
    privateKey: SESSION_PRIVATE_KEY,
    publicKey: SESSION_PUBLIC_KEY,
  });
  mockCreateSession.mockResolvedValue({ sessionId: SESSION_1, expiresAt, userId: 'user-1' });
  return { sessionId: SESSION_1, expiresAt, userId: 'user-1', deviceId: DEVICE_1 };
}

async function withSession(opts?: Parameters<typeof stubLoginMocks>[0]) {
  const info = stubLoginMocks(opts);
  const g = initializedSdk();
  await g.login();
  return { g, ...info };
}

describe('Nymity', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    onUnauthorizedRef.current = undefined;
    mockBase64UrlToBuffer.mockReturnValue(new Uint8Array(32).buffer);
    mockBufferToBase64Url.mockReturnValue('challenge-b64url');
    mockToBase64.mockReturnValue('root-pub-b64');
    mockSignDeviceBindingJWS.mockResolvedValue('root-sig');
    mockSignSessionBindingJWS.mockResolvedValue('session-binding');
    mockApiClientSignRequest.mockResolvedValue('sig-abc');
    mockKeyStoreLoad.mockResolvedValue(storedSession());
    mockKeyStoreSave.mockResolvedValue(true);
    mockKeyStoreClear.mockResolvedValue(undefined);
    mockCreateKeyStore.mockReturnValue({
      load: mockKeyStoreLoad,
      save: mockKeyStoreSave,
      clear: mockKeyStoreClear,
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  describe('ensureInitialized', () => {
    it('throws NOT_INITIALIZED before init()', async () => {
      const g = sdk();
      await expect(g.createIdentity()).rejects.toThrow(NymityError);
      await expect(g.createIdentity()).rejects.toThrow('init()');
    });

    it('does not throw after init()', () => {
      const g = sdk();
      g.init();
      expect(() => g.getSession()).not.toThrow();
    });
  });

  describe('createIdentity', () => {
    it('throws when WebAuthn is not supported', async () => {
      mockIsWebAuthnSupported.mockReturnValue(false);
      const g = initializedSdk();
      await expect(g.createIdentity()).rejects.toThrow(NymityError);
    });

    it('registers user, creates passkey, registers device and returns mnemonic', async () => {
      stubCreateIdentityMocks();

      const g = initializedSdk();
      const result = await g.createIdentity();

      expect(Array.isArray(result.mnemonic)).toBe(true);
      expect(result.mnemonic.length).toBe(12);
      expect(result.userId).toBe('user-1');
      expect(result.deviceId).toBe(DEVICE_1);
      expect(mockRegisterUser).toHaveBeenCalledWith({ rootPublicKey: 'root-pub-b64' });
      expect(mockCreatePasskey).toHaveBeenCalled();
      expect(mockRegisterDevice).toHaveBeenCalledWith(
        expect.objectContaining({ userId: 'user-1', rootSignature: 'root-sig' })
      );
    });

    it('signs the hash of the attestationObject it submits', async () => {
      stubCreateIdentityMocks();

      await initializedSdk().createIdentity();

      expect(mockSignDeviceBindingJWS).toHaveBeenCalledWith(
        expect.objectContaining({ purpose: 'register-device', attestationHash: 'sha256(ao)' }),
        expect.anything(),
        'http://localhost'
      );
      expect(mockRegisterDevice).toHaveBeenCalledWith(
        expect.objectContaining({
          registrationResponse: expect.objectContaining({
            response: expect.objectContaining({ attestationObject: 'ao' }),
          }),
        })
      );
    });
  });

  describe('login', () => {
    it('returns full SessionInfo on success', async () => {
      const info = stubLoginMocks();
      const g = initializedSdk();
      const result = await g.login();

      expect(result).toEqual({
        sessionId: info.sessionId,
        userId: info.userId,
        deviceId: info.deviceId,
        expiresAt: info.expiresAt,
      });
      expect(g.getSession()).toMatchObject({ sessionId: info.sessionId, deviceId: DEVICE_1 });
    });

    it('rethrows when signSessionBindingJWS throws', async () => {
      stubLoginMocks();
      mockSignSessionBindingJWS.mockRejectedValue(new Error('jws fail'));
      await expect(initializedSdk().login()).rejects.toThrow('jws fail');
    });
  });

  describe('session keypair persistence', () => {
    it('scopes the stored keypair to the backend URL', () => {
      new Nymity({ backendUrl: 'https://auth.example.com/' });
      expect(mockCreateKeyStore).toHaveBeenCalledWith('https://auth.example.com');
    });

    it('stores the session id and keypair after the server creates the session', async () => {
      await withSession();
      expect(mockKeyStoreSave).toHaveBeenCalledTimes(1);
      expect(mockKeyStoreSave).toHaveBeenCalledWith(storedSession(SESSION_1));
      expect(mockCreateSession.mock.invocationCallOrder[0]).toBeLessThan(
        mockKeyStoreSave.mock.invocationCallOrder[0]
      );
    });

    it('does not store a keypair when session creation fails', async () => {
      stubLoginMocks();
      mockCreateSession.mockRejectedValue(new Error('rejected'));
      await expect(initializedSdk().login()).rejects.toThrow('rejected');
      expect(mockKeyStoreSave).not.toHaveBeenCalled();
    });

    it('logs in with an in-memory session when the keypair cannot be stored', async () => {
      mockKeyStoreSave.mockResolvedValue(false);
      const { g, sessionId } = await withSession();
      expect(g.getSession()).toMatchObject({ sessionId });
    });

    it('keeps the stored keypair when the session expires by the local clock', async () => {
      const { g } = await withSession({ expiresAt: Date.now() - 1000 });
      expect(g.getSession()).toBeNull();
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });

    it('clears the stored keypair on revokeAllSessions', async () => {
      const { g } = await withSession();
      mockRevokeAllSessions.mockResolvedValue({ revoked: 1 });
      await g.revokeAllSessions();
      expect(mockKeyStoreClear).toHaveBeenCalledTimes(1);
      expect(mockKeyStoreClear).toHaveBeenCalledWith(SESSION_1);
    });
  });

  describe('logout', () => {
    it('revokes session server-side, wipes key, and clears session', async () => {
      const { g, sessionId } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      await g.logout();

      expect(mockRevokeSession).toHaveBeenCalledWith(
        sessionId,
        sessionId,
        expect.any(Number),
        'sig-abc',
        expect.any(String)
      );
      expect(g.getSession()).toBeNull();
      expect(mockKeyStoreClear).toHaveBeenCalledWith(sessionId);
    });

    it('keeps the session and rethrows when server revocation fails', async () => {
      const { g, sessionId } = await withSession();
      const cb = vi.fn();
      g.onSessionChange(cb);
      mockRevokeSession.mockRejectedValue(new Error('network'));

      await expect(g.logout()).rejects.toThrow('network');

      // Still logged in: server never confirmed revocation, so nothing is hidden.
      expect(g.getSession()).toMatchObject({ sessionId });
      expect(cb).not.toHaveBeenCalled();
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });

    it('is a no-op when no session is active', async () => {
      const g = initializedSdk();
      await expect(g.logout()).resolves.toBeUndefined();
      expect(mockRevokeSession).not.toHaveBeenCalled();
    });
  });

  describe('getSession', () => {
    it('returns null when not logged in', () => {
      expect(initializedSdk().getSession()).toBeNull();
    });

    it('does not expose sessionPrivateKey', async () => {
      const { g } = await withSession();
      const info = g.getSession();
      expect(info).not.toHaveProperty('sessionPrivateKey');
      expect(info).toMatchObject({ sessionId: SESSION_1, userId: 'user-1', deviceId: DEVICE_1 });
    });

    it('returns null once the session has passed its expiry', async () => {
      const { g } = await withSession({ expiresAt: Date.now() - 1000 });
      expect(g.getSession()).toBeNull();
    });

    it('fires onSessionChange(null) the first time an expired session is observed', async () => {
      const { g } = await withSession({ expiresAt: Date.now() - 1000 });
      const cb = vi.fn();
      g.onSessionChange(cb);

      expect(g.getSession()).toBeNull();
      expect(cb).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledWith(null);

      // Session is already cleared: a second read neither returns it nor re-fires.
      expect(g.getSession()).toBeNull();
      expect(cb).toHaveBeenCalledTimes(1);
    });
  });

  describe('isSessionExpired', () => {
    it('returns true when no session', () => {
      expect(initializedSdk().isSessionExpired()).toBe(true);
    });

    it('returns false when session is active', async () => {
      const { g } = await withSession();
      expect(g.isSessionExpired()).toBe(false);
    });

    it('returns true when session is past expiresAt', async () => {
      const { g } = await withSession({ expiresAt: Date.now() - 1000 });
      expect(g.isSessionExpired()).toBe(true);
    });
  });

  describe('getSessionHeaders', () => {
    const DATA_URL = 'https://api.example.com/api/data';

    it('signs the full URL including the query string, without the fragment', async () => {
      const { g } = await withSession();
      await g.getSessionHeaders('get', 'https://API.example.com/api/data?page=2#top');
      expect(mockApiClientSignRequest).toHaveBeenLastCalledWith(
        expect.objectContaining({ htm: 'GET', htu: 'https://api.example.com/api/data?page=2' }),
        expect.anything()
      );
    });

    it('resolves a relative URL against the page URL', async () => {
      const { g } = await withSession();
      vi.stubGlobal('location', { href: 'https://app.example.com/dashboard' });
      try {
        await g.getSessionHeaders('GET', '/api/data?page=2');
      } finally {
        vi.unstubAllGlobals();
      }
      expect(mockApiClientSignRequest).toHaveBeenLastCalledWith(
        expect.objectContaining({ htu: 'https://app.example.com/api/data?page=2' }),
        expect.anything()
      );
    });

    it('throws INVALID_INPUT for a relative URL when there is no page URL', async () => {
      const { g } = await withSession();
      const err = (await g.getSessionHeaders('GET', '/api/data').catch(e => e)) as NymityError;
      expect(err).toBeInstanceOf(NymityError);
      expect(err.code).toBe(ErrorCodes.INVALID_INPUT);
    });

    it('throws NO_KEYS when no session', async () => {
      const g = initializedSdk();
      await expect(g.getSessionHeaders('GET', DATA_URL)).rejects.toThrow(NymityError);
    });

    it('throws NO_KEYS for an expired session without calling the server', async () => {
      const { g } = await withSession({ expiresAt: Date.now() - 1000 });
      const err = (await g.getSessionHeaders('GET', DATA_URL).catch(e => e)) as NymityError;
      expect(err.code).toBe(ErrorCodes.NO_KEYS);
      expect(mockGetCurrentSession).not.toHaveBeenCalled();
      expect(g.getSession()).toBeNull();
    });

    it('returns Authorization, Nonce, Timestamp, and Signature headers', async () => {
      const { g, sessionId } = await withSession();
      const headers = await g.getSessionHeaders('GET', DATA_URL);
      expect(headers.Authorization).toBe(`Nymity-Session ${sessionId}`);
      expect(headers['X-Nymity-Nonce']).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
      );
      expect(headers['X-Nymity-Timestamp']).toMatch(/^\d+$/);
      expect(headers['X-Nymity-Signature']).toBe('sig-abc');
    });
  });

  describe('restoreSession single-flight', () => {
    it('deduplicates concurrent restoreSession() calls into one attempt', async () => {
      const g = initializedSdk();
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      const cb = vi.fn();
      g.onSessionChange(cb);

      await Promise.all([g.restoreSession(), g.restoreSession(), g.restoreSession()]);

      // One shared attempt: one key load, one network call, one notification.
      expect(mockKeyStoreLoad).toHaveBeenCalledTimes(1);
      expect(mockGetCurrentSession).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledTimes(1);
    });
  });

  describe('getDevices', () => {
    it('throws NO_KEYS when no session', async () => {
      const g = initializedSdk();
      await expect(g.getDevices()).rejects.toThrow(NymityError);
    });

    it('returns device list on success', async () => {
      const { g } = await withSession();
      mockGetDevices.mockResolvedValue({
        devices: [{ id: DEVICE_1, credentialId: 'cred-id', name: 'My Device', createdAt: 0 }],
      });
      const devices = await g.getDevices();
      expect(devices).toHaveLength(1);
      expect(devices[0].id).toBe(DEVICE_1);
    });
  });

  describe('revokeDevice', () => {
    const MNEMONIC = 'word '.repeat(12).trim();

    it('works without an active session', async () => {
      const g = initializedSdk();
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRevokeDevice.mockResolvedValue({ ok: true });

      await expect(
        g.revokeDevice(DEVICE_1, MNEMONIC, 'user-1', 'cred-id')
      ).resolves.toBeUndefined();
      expect(mockSignDeviceBindingJWS).toHaveBeenCalledWith(
        {
          purpose: 'revoke-device',
          userId: 'user-1',
          credentialId: 'cred-id',
          challenge: DEVICE_1,
        },
        expect.anything(),
        'http://localhost'
      );
    });

    it.each(['x/..', `${DEVICE_1} `])(
      'rejects the non-UUID deviceId %j before signing',
      async deviceId => {
        const g = initializedSdk();
        await expect(g.revokeDevice(deviceId, MNEMONIC, 'user-1', 'cred-id')).rejects.toMatchObject(
          {
            code: ErrorCodes.INVALID_INPUT,
          }
        );
        expect(mockDeriveRootKeys).not.toHaveBeenCalled();
        expect(mockRevokeDevice).not.toHaveBeenCalled();
      }
    );

    it('calls revokeDevice API with correct deviceId and root signature', async () => {
      const g = initializedSdk();
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRevokeDevice.mockResolvedValue({ ok: true });

      await g.revokeDevice(DEVICE_1, MNEMONIC, 'user-1', 'cred-id');

      expect(mockRevokeDevice).toHaveBeenCalledWith(DEVICE_1, 'root-sig');
    });

    it('clears local state and fires onSessionChange when revoking the current device', async () => {
      const { g } = await withSession(); // session is bound to DEVICE_1
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRevokeDevice.mockResolvedValue({ ok: true });
      const cb = vi.fn();
      g.onSessionChange(cb);

      await g.revokeDevice(DEVICE_1, MNEMONIC, 'user-1', 'cred-id');

      expect(cb).toHaveBeenCalledWith(null);
      expect(g.getSession()).toBeNull();
      expect(mockKeyStoreClear).toHaveBeenCalledTimes(1);
    });

    it('leaves the current session intact when revoking a different device', async () => {
      const { g, sessionId } = await withSession(); // session is bound to DEVICE_1
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRevokeDevice.mockResolvedValue({ ok: true });
      const cb = vi.fn();
      g.onSessionChange(cb);

      await g.revokeDevice(DEVICE_2, MNEMONIC, 'user-1', 'cred-id');

      expect(cb).not.toHaveBeenCalled();
      expect(g.getSession()?.sessionId).toBe(sessionId);
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });
  });

  describe('getSessions', () => {
    it('throws NO_KEYS when no session', async () => {
      const g = initializedSdk();
      await expect(g.getSessions()).rejects.toThrow(NymityError);
    });

    it('returns session list on success', async () => {
      const { g } = await withSession();
      mockGetSessions.mockResolvedValue({
        sessions: [
          {
            id: SESSION_1,
            deviceId: DEVICE_1,
            createdAt: '2024-01-01T00:00:00.000Z',
            lastUsedAt: null,
            expiresAt: '2024-01-08T00:00:00.000Z',
            isCurrent: true,
          },
        ],
      });
      const sessions = await g.getSessions();
      expect(sessions).toHaveLength(1);
      expect(sessions[0].id).toBe(SESSION_1);
      expect(sessions[0].expiresAt).toBe(new Date('2024-01-08T00:00:00.000Z').getTime());
    });

    it('calls getSessions with correct session auth args', async () => {
      const { g, sessionId } = await withSession();
      mockGetSessions.mockResolvedValue({ sessions: [] });
      await g.getSessions();
      expect(mockGetSessions).toHaveBeenCalledWith(
        sessionId,
        expect.any(Number),
        'sig-abc',
        expect.any(String)
      );
    });
  });

  describe('revokeSession', () => {
    it('throws NO_KEYS when no session', async () => {
      const g = initializedSdk();
      await expect(g.revokeSession(OTHER_SESSION)).rejects.toThrow(NymityError);
    });

    it.each(['x/..', `${OTHER_SESSION} `])(
      'rejects the non-UUID targetSessionId %j before signing',
      async target => {
        const { g } = await withSession();
        await expect(g.revokeSession(target)).rejects.toMatchObject({
          code: ErrorCodes.INVALID_INPUT,
        });
        expect(mockRevokeSession).not.toHaveBeenCalled();
      }
    );

    it('revokes another session without clearing local session', async () => {
      const { g, sessionId } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      await g.revokeSession(OTHER_SESSION);
      expect(mockRevokeSession).toHaveBeenCalledWith(
        OTHER_SESSION,
        sessionId,
        expect.any(Number),
        'sig-abc',
        expect.any(String)
      );
      expect(g.getSession()).not.toBeNull();
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });

    it('wipes session key and clears session when revoking own session', async () => {
      const { g, sessionId } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      await g.revokeSession(sessionId);
      expect(g.getSession()).toBeNull();
      expect(mockKeyStoreClear).toHaveBeenCalledTimes(1);
    });
  });

  describe('revokeAllSessions', () => {
    it('throws NO_KEYS when no active session', async () => {
      const g = initializedSdk();
      await expect(g.revokeAllSessions()).rejects.toThrow(NymityError);
    });

    it('calls the API with signed session headers', async () => {
      const { g, sessionId } = await withSession();
      mockRevokeAllSessions.mockResolvedValue({ revoked: 3 });
      await g.revokeAllSessions();
      expect(mockRevokeAllSessions).toHaveBeenCalledWith(
        sessionId,
        expect.any(Number),
        'sig-abc',
        expect.any(String)
      );
    });

    it('clears local session and fires onSessionChange with null', async () => {
      const { g } = await withSession();
      mockRevokeAllSessions.mockResolvedValue({ revoked: 2 });
      const cb = vi.fn();
      g.onSessionChange(cb);
      await g.revokeAllSessions();
      expect(g.getSession()).toBeNull();
      expect(cb).toHaveBeenCalledWith(null);
    });
  });

  describe('recoverIdentity', () => {
    it('throws when WebAuthn is not supported', async () => {
      mockIsWebAuthnSupported.mockReturnValue(false);
      const g = initializedSdk();
      await expect(g.recoverIdentity('mnemonic')).rejects.toThrow(NymityError);
    });

    it('recovers account and returns userId + new deviceId', async () => {
      mockIsWebAuthnSupported.mockReturnValue(true);
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRecoverAccount.mockResolvedValue({ userId: 'user-1', options: makeOptions() });
      mockCreatePasskey.mockResolvedValue(makePasskeyResponse());
      mockRegisterDevice.mockResolvedValue({ deviceId: DEVICE_2, credentialId: 'cred-id' });

      const g = initializedSdk();
      const result = await g.recoverIdentity('word '.repeat(12).trim());

      expect(result.userId).toBe('user-1');
      expect(result.deviceId).toBe(DEVICE_2);
      expect(mockSignDeviceBindingJWS).toHaveBeenCalledWith(
        expect.objectContaining({ purpose: 'recover-device', attestationHash: 'sha256(ao)' }),
        expect.anything(),
        'http://localhost'
      );
    });

    it('maps a 404 to INVALID_INPUT and never prompts for a passkey', async () => {
      mockIsWebAuthnSupported.mockReturnValue(true);
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRecoverAccount.mockRejectedValue(
        new NymityError('user_not_found', ErrorCodes.API_ERROR, undefined, 404)
      );

      const g = initializedSdk();
      const err = (await g.recoverIdentity('word '.repeat(12).trim()).catch(e => e)) as NymityError;

      expect(err).toBeInstanceOf(NymityError);
      expect(err.code).toBe(ErrorCodes.INVALID_INPUT);
      expect(mockCreatePasskey).not.toHaveBeenCalled();
    });

    it('rethrows a non-404 recover error unchanged and never prompts for a passkey', async () => {
      mockIsWebAuthnSupported.mockReturnValue(true);
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      const serverError = new NymityError('boom', ErrorCodes.API_ERROR, undefined, 500);
      mockRecoverAccount.mockRejectedValue(serverError);

      const g = initializedSdk();
      await expect(g.recoverIdentity('word '.repeat(12).trim())).rejects.toBe(serverError);
      expect(mockCreatePasskey).not.toHaveBeenCalled();
    });
  });

  describe('onSessionChange', () => {
    it('fires with session info after login', async () => {
      const cb = vi.fn();
      const info = stubLoginMocks();
      const g = initializedSdk();
      g.onSessionChange(cb);
      await g.login();
      expect(cb).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledWith(expect.objectContaining({ sessionId: info.sessionId }));
    });

    it('fires with null after logout', async () => {
      const { g } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      const cb = vi.fn();
      g.onSessionChange(cb);
      await g.logout();
      expect(cb).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledWith(null);
    });

    it('fires with session info after restoreSession', async () => {
      const cb = vi.fn();
      const g = initializedSdk();
      g.onSessionChange(cb);
      mockKeyStoreLoad.mockResolvedValue(storedSession('sess-restored'));
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse('sess-restored'));
      await g.restoreSession();
      expect(cb).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledWith(expect.objectContaining({ sessionId: 'sess-restored' }));
    });

    it('fires with null when revoking the current session', async () => {
      const { g, sessionId } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      const cb = vi.fn();
      g.onSessionChange(cb);
      await g.revokeSession(sessionId);
      expect(cb).toHaveBeenCalledTimes(1);
      expect(cb).toHaveBeenCalledWith(null);
    });

    it('does not fire when revoking a different session', async () => {
      const { g } = await withSession();
      mockRevokeSession.mockResolvedValue({ ok: true });
      const cb = vi.fn();
      g.onSessionChange(cb);
      await g.revokeSession(OTHER_SESSION);
      expect(cb).not.toHaveBeenCalled();
    });

    it('does not throw when no callback is registered', async () => {
      const info = stubLoginMocks();
      const g = initializedSdk();
      await expect(g.login()).resolves.toMatchObject({ sessionId: info.sessionId });
    });
  });

  describe('recoverAndLogin', () => {
    it('recovers identity then logs in and returns SessionInfo', async () => {
      mockIsWebAuthnSupported.mockReturnValue(true);
      mockDeriveRootKeys.mockResolvedValue(makeRootKeySet());
      mockRecoverAccount.mockResolvedValue({ userId: 'user-1', options: makeOptions() });
      mockCreatePasskey.mockResolvedValue(makePasskeyResponse());
      mockRegisterDevice.mockResolvedValue({ deviceId: DEVICE_2, credentialId: 'cred-id' });
      const info = stubLoginMocks();

      const g = initializedSdk();
      const result = await g.recoverAndLogin('word '.repeat(12).trim());

      expect(result).toMatchObject({
        sessionId: info.sessionId,
        userId: info.userId,
        deviceId: info.deviceId,
      });
      expect(g.getSession()).not.toBeNull();
    });
  });

  describe('onUnauthorized interceptor callback', () => {
    function capturedOnUnauthorized() {
      const cb = onUnauthorizedRef.current;
      if (!cb) {
        throw new Error('onUnauthorized not captured, was Nymity constructed?');
      }
      return cb;
    }

    it('ends the current session when its request gets a 401', async () => {
      const { g, sessionId } = await withSession();
      const cb = vi.fn();
      g.onSessionChange(cb);

      await capturedOnUnauthorized()(sessionId);

      expect(g.getSession()).toBeNull();
      expect(mockKeyStoreClear).toHaveBeenCalledWith(sessionId);
      expect(cb).toHaveBeenCalledWith(null);
    });

    it('leaves a newer session alone when a 401 arrives for an older one', async () => {
      const { g } = await withSession();
      const cb = vi.fn();
      g.onSessionChange(cb);

      await capturedOnUnauthorized()('sess-old');

      expect(g.getSession()).toMatchObject({ sessionId: SESSION_1 });
      expect(mockKeyStoreClear).toHaveBeenCalledWith('sess-old');
      expect(cb).not.toHaveBeenCalled();
    });

    it('does not retry or call the server', async () => {
      const { sessionId } = await withSession();
      mockApiClientSignRequest.mockClear();

      await capturedOnUnauthorized()(sessionId);

      expect(mockGetCurrentSession).not.toHaveBeenCalled();
      expect(mockApiClientSignRequest).not.toHaveBeenCalled();
    });
  });

  describe('restoreSession', () => {
    it('throws NOT_INITIALIZED before init()', async () => {
      const g = sdk();
      await expect(g.restoreSession()).rejects.toThrow(NymityError);
    });

    it('signs a GET of the current session with the stored id and key', async () => {
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      await initializedSdk().restoreSession();

      expect(mockApiClientSignRequest).toHaveBeenCalledWith(
        expect.objectContaining({
          htm: 'GET',
          htu: 'http://localhost/api/sessions/current',
          sessionId: SESSION_1,
        }),
        SESSION_PRIVATE_KEY
      );
      expect(mockGetCurrentSession).toHaveBeenCalledWith(
        SESSION_1,
        expect.any(Number),
        'sig-abc',
        expect.any(String)
      );
    });

    it('sets the session from the server response', async () => {
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      const g = initializedSdk();
      await g.restoreSession();
      expect(g.getSession()).toMatchObject({
        sessionId: SESSION_1,
        userId: 'user-1',
        deviceId: DEVICE_1,
      });
    });

    it('never generates a new key or binds a new session', async () => {
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      await initializedSdk().restoreSession();
      expect(mockGenerateSessionKeypair).not.toHaveBeenCalled();
      expect(mockSignSessionBindingJWS).not.toHaveBeenCalled();
      expect(mockCreateSession).not.toHaveBeenCalled();
      expect(mockKeyStoreSave).not.toHaveBeenCalled();
    });

    it('throws NO_KEYS without calling the server when nothing is stored', async () => {
      mockKeyStoreLoad.mockResolvedValue(null);
      const err = (await initializedSdk()
        .restoreSession()
        .catch(e => e)) as NymityError;
      expect(err.code).toBe('NO_KEYS');
      expect(mockGetCurrentSession).not.toHaveBeenCalled();
      expect(mockGenerateSessionKeypair).not.toHaveBeenCalled();
    });

    it('falls back to the in-memory session when storage holds none', async () => {
      const memoryPrivate = new Uint8Array(32).fill(7);
      const memoryPublic = new Uint8Array(32).fill(8);
      stubLoginMocks();
      mockGenerateSessionKeypair.mockResolvedValue({
        privateKey: memoryPrivate,
        publicKey: memoryPublic,
      });
      const g = initializedSdk();
      await g.login();
      mockKeyStoreLoad.mockResolvedValue(null);
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      mockApiClientSignRequest.mockClear();

      await g.restoreSession();

      expect(mockApiClientSignRequest).toHaveBeenCalledWith(
        expect.objectContaining({ sessionId: SESSION_1 }),
        memoryPrivate
      );
      expect(g.getSession()).toMatchObject({ sessionId: SESSION_1 });
    });

    it('converts a 401 to NO_KEYS and clears that stored session', async () => {
      mockGetCurrentSession.mockRejectedValue(unauthorized());
      const g = initializedSdk();
      const err = (await g.restoreSession().catch(e => e)) as NymityError;
      expect(err.code).toBe('NO_KEYS');
      expect(err.message).toContain('No active session');
      expect(mockKeyStoreClear).toHaveBeenCalledWith(SESSION_1);
      expect(g.getSession()).toBeNull();
    });

    it('ends the in-memory session when the server rejects it with a 401', async () => {
      const { g } = await withSession();
      const cb = vi.fn();
      g.onSessionChange(cb);
      mockKeyStoreLoad.mockResolvedValue(null);
      mockGetCurrentSession.mockRejectedValue(unauthorized());

      await expect(g.restoreSession()).rejects.toMatchObject({ code: 'NO_KEYS' });

      expect(g.getSession()).toBeNull();
      expect(cb).toHaveBeenCalledWith(null);
    });

    it('keeps the stored session when the device clock is skewed', async () => {
      mockGetCurrentSession.mockRejectedValue(
        new NymityError('clock skew', ErrorCodes.CLOCK_SKEW, undefined, 401)
      );
      const err = (await initializedSdk()
        .restoreSession()
        .catch(e => e)) as NymityError;
      expect(err.code).toBe('CLOCK_SKEW');
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });

    it('rethrows non-401 errors and keeps the stored session', async () => {
      mockGetCurrentSession.mockRejectedValue(new Error('network error'));
      await expect(initializedSdk().restoreSession()).rejects.toThrow('network error');
      expect(mockKeyStoreClear).not.toHaveBeenCalled();
    });

    it('keeps a session from a login that finished while the check was in flight', async () => {
      let respond: ((value: unknown) => void) | undefined;
      mockGetCurrentSession.mockReturnValue(
        new Promise(resolve => {
          respond = resolve;
        })
      );
      mockKeyStoreLoad.mockResolvedValue(storedSession('sess-old'));
      const g = initializedSdk();
      const restoring = g.restoreSession();
      await vi.waitFor(() => expect(respond).toBeDefined());

      stubLoginMocks();
      await g.login();
      respond?.(currentSessionResponse('sess-old'));
      await restoring;

      expect(g.getSession()).toMatchObject({ sessionId: SESSION_1 });
    });

    it('leaves session null when restore fails', async () => {
      mockGetCurrentSession.mockRejectedValue(new Error('gone'));
      const g = initializedSdk();
      await expect(g.restoreSession()).rejects.toThrow();
      expect(g.getSession()).toBeNull();
    });

    it('does not use the Web Locks API', async () => {
      const request = vi.fn();
      vi.stubGlobal('navigator', { locks: { request } });
      mockGetCurrentSession.mockResolvedValue(currentSessionResponse());
      await initializedSdk().restoreSession();
      expect(request).not.toHaveBeenCalled();
    });
  });

  describe('init', () => {
    it('enables guarded methods synchronously without awaiting', async () => {
      const g = sdk();
      await expect(g.logout()).rejects.toThrow(NymityError);
      g.init();
      await expect(g.logout()).resolves.toBeUndefined();
    });

    it('is idempotent and safe to call multiple times', async () => {
      const g = sdk();
      g.init();
      g.init();
      g.init();
      await expect(g.logout()).resolves.toBeUndefined();
    });
  });

  describe('guessDeviceName fallback', () => {
    it('uses "Unknown Device" when navigator is undefined', async () => {
      stubCreateIdentityMocks();
      vi.stubGlobal('navigator', undefined);
      const g = new Nymity({ backendUrl: 'http://localhost' });
      g.init();
      await g.createIdentity();
      vi.unstubAllGlobals();

      expect(mockRegisterDevice).toHaveBeenCalledWith(
        expect.objectContaining({ deviceName: 'Unknown Device' })
      );
    });

    it('uses matched UA hint when userAgent is recognised', async () => {
      stubCreateIdentityMocks();
      vi.stubGlobal('navigator', { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)' });
      const g = new Nymity({ backendUrl: 'http://localhost' });
      g.init();
      await g.createIdentity();
      vi.unstubAllGlobals();

      expect(mockRegisterDevice).toHaveBeenCalledWith(
        expect.objectContaining({ deviceName: 'iPhone' })
      );
    });
  });
});
