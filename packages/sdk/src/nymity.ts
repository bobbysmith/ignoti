/**
 * Main Nymity SDK class. Three-layer identity model:
 *   1. Root identity (BIP39 mnemonic and Ed25519) - recovery and high-stakes ops.
 *   2. Device identity (WebAuthn passkey) - daily auth.
 *   3. Session identity (ephemeral Ed25519) - silent request signing.
 *
 * Session identity is a session id plus a keypair generated via WebCrypto at
 * login. Both are kept in IndexedDB so that restoreSession() can resume the
 * session after a page reload; a session keeps the same key for its whole life.
 * The SDK persists nothing else, and no cookies are used.
 *
 * The session private key is non-extractable - its bytes never enter the JS
 * heap, in memory or in storage. Root key
 * bytes are zeroed after use as a best-effort measure; JavaScript cannot
 * guarantee secure erasure (GC may copy buffers before they are zeroed).
 */

import { canonicalRequestUrl } from '@nymity/shared';
import { ApiClient, createApiClient } from './api/client';
import { signDeviceBindingJWS } from './api/root-jws';
import { signSessionBindingJWS } from './api/session-jws';
import { validateUuid } from './api/validation';
import {
  creationOptionsFromServer,
  extractChallenge,
  requestOptionsFromServer,
} from './auth/options';
import { createPasskey, getPasskeyAssertion, isWebAuthnSupported } from './auth/passkey';
import {
  API_ENDPOINTS,
  ERROR_MESSAGES,
  HTTP_HEADERS,
  SESSION_AUTH_SCHEME,
  UA_HINTS,
} from './constants';
import {
  deriveRootKeysFromMnemonic,
  generateMnemonic,
  generateSessionSigningKeypair,
  sha256Base64Url,
  toBase64,
} from './core/crypto';
import { ErrorCodes, NymityError } from './core/errors';
import {
  createSessionKeyStore,
  type SessionKeyStore,
  type StoredSession,
} from './core/session-key-store';
import type {
  CreateIdentityResult,
  DeviceInfo,
  NymityOptions,
  RecoverIdentityResult,
  SessionInfo,
  SessionListItem,
} from './types';

interface ActiveSession {
  sessionId: string;
  userId: string;
  deviceId: string;
  expiresAt: number;
  sessionPrivateKey: CryptoKey;
  sessionPublicKey: CryptoKey;
}

export class Nymity {
  private readonly apiClient: ApiClient;
  private readonly backendUrl: string;
  private readonly defaultDeviceName?: string;
  private initialized = false;
  private session: ActiveSession | null = null;
  private readonly sessionKeys: SessionKeyStore;
  private restorePromise: Promise<void> | null = null;
  private sessionChangeCallback: ((session: SessionInfo | null) => void) | null = null;

  constructor(options: NymityOptions) {
    this.apiClient = createApiClient({
      baseUrl: options.backendUrl,
      ...options.apiClientOptions,
      onUnauthorized: sessionId => this.handleUnauthorized(sessionId),
    });
    this.backendUrl = options.backendUrl.replace(/\/$/, '');
    this.sessionKeys = createSessionKeyStore(this.backendUrl);
    this.defaultDeviceName = options.defaultDeviceName;
  }

  /** `htu` for a request to the Nymity server. */
  private backendHtu(path: string): string {
    return canonicalRequestUrl(`${this.backendUrl}${path}`);
  }

  /** `htu` for an integrator request. Relative URLs resolve against the page URL. */
  private resolveHtu(url: string): string {
    try {
      const base = typeof location !== 'undefined' ? location.href : undefined;
      return canonicalRequestUrl(new URL(url, base).href);
    } catch {
      throw new NymityError(ERROR_MESSAGES.INVALID_REQUEST_URL, ErrorCodes.INVALID_INPUT);
    }
  }

  /**
   * Single-flights the restore so concurrent callers on this instance (a
   * StrictMode double-invoke, say) share one request.
   */
  private dedupedRestore(): Promise<void> {
    if (!this.restorePromise) {
      this.restorePromise = this.performRestore().finally(() => {
        this.restorePromise = null;
      });
    }
    return this.restorePromise;
  }

  /** A signed request for `sessionId` got a 401, so that session is dead. */
  private async handleUnauthorized(sessionId: string): Promise<void> {
    await this.endSession(sessionId);
  }

  onSessionChange(callback: (session: SessionInfo | null) => void): void {
    this.sessionChangeCallback = callback;
  }

  private notifySessionChange(): void {
    this.sessionChangeCallback?.(this.getSession());
  }

  init(): void {
    if (this.initialized) {
      return;
    }
    this.initialized = true;
  }

  async restoreSession(): Promise<void> {
    this.ensureInitialized();
    await this.dedupedRestore();
  }

  /**
   * Resumes the stored session, or the in-memory one when storage holds none,
   * by asking the server whether it is still live. Never generates a new key:
   * the server only accepts the key the session was created with.
   */
  private async performRestore(): Promise<void> {
    const candidate = (await this.sessionKeys.load()) ?? this.inMemorySession();
    if (!candidate) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const { sessionId, privateKey, publicKey } = candidate;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const signature = await ApiClient.signRequest(
      {
        htm: 'GET',
        htu: this.backendHtu(API_ENDPOINTS.SESSIONS.CURRENT),
        iat,
        jti,
        sessionId,
      },
      privateKey
    );

    let response: Awaited<ReturnType<ApiClient['sessions']['getCurrentSession']>>;
    try {
      response = await this.apiClient.sessions.getCurrentSession(sessionId, iat, signature, jti);
    } catch (error) {
      // A skewed clock also arrives as a 401, but the session itself is fine.
      if (
        error instanceof NymityError &&
        error.httpStatus === 401 &&
        error.code !== ErrorCodes.CLOCK_SKEW
      ) {
        await this.endSession(sessionId);
        throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
      }
      throw error;
    }

    // A login that finished while this request was in flight wins.
    if (this.session && this.session.sessionId !== sessionId) {
      return;
    }
    this.session = {
      sessionId,
      userId: response.userId,
      deviceId: response.deviceId,
      expiresAt: response.expiresAt,
      sessionPrivateKey: privateKey,
      sessionPublicKey: publicKey,
    };
    this.notifySessionChange();
  }

  private inMemorySession(): StoredSession | null {
    if (!this.session) return null;
    return {
      sessionId: this.session.sessionId,
      privateKey: this.session.sessionPrivateKey,
      publicKey: this.session.sessionPublicKey,
    };
  }

  /**
   * Ends `sessionId` locally after the server revoked or rejected it. Leaves a
   * newer session alone when one replaced it in the meantime.
   */
  private async endSession(sessionId: string): Promise<void> {
    await this.sessionKeys.clear(sessionId);
    if (this.session?.sessionId === sessionId) {
      this.session = null;
      this.notifySessionChange();
    }
  }

  private ensureInitialized(): void {
    if (!this.initialized) {
      throw new NymityError(ERROR_MESSAGES.NOT_INITIALIZED, ErrorCodes.NOT_INITIALIZED);
    }
  }

  /**
   * Creates a new identity end-to-end:
   *   1. Generate mnemonic and root keys.
   *   2. POST /register with rootPublicKey -> server returns userId and WebAuthn options.
   *   3. Browser produces a passkey credential.
   *   4. SDK signs a device-binding JWS with the root key.
   *   5. POST /register/device with the registration response and root signature.
   *
   * Caller must persist the returned mnemonic offline (it is the only recovery path).
   */
  async createIdentity(): Promise<CreateIdentityResult> {
    this.ensureInitialized();
    if (!isWebAuthnSupported()) {
      throw new NymityError(ERROR_MESSAGES.WEB_AUTHN_NOT_SUPPORTED, ErrorCodes.INVALID_INPUT);
    }

    const mnemonic = generateMnemonic();
    const rootKeySet = await deriveRootKeysFromMnemonic(mnemonic.join(' '));
    const rootPublicKey = toBase64(rootKeySet.signing.publicKey);

    const registerResponse = await this.apiClient.auth.registerUser({ rootPublicKey });
    const { userId, options } = registerResponse;

    const passkeyOptions = creationOptionsFromServer(options);
    const passkeyResponse = await createPasskey(passkeyOptions);

    const challengeB64Url = extractChallenge(passkeyOptions);
    const rootSignature = await signDeviceBindingJWS(
      {
        purpose: 'register-device',
        userId,
        credentialId: passkeyResponse.id,
        challenge: challengeB64Url,
        attestationHash: await sha256Base64Url(passkeyResponse.response.attestationObject),
      },
      rootKeySet.signing.privateKey,
      this.backendUrl
    );

    const deviceResponse = await this.apiClient.auth.registerDevice({
      userId,
      registrationResponse: passkeyResponse,
      rootSignature,
      deviceName: this.defaultDeviceName ?? this.guessDeviceName(),
    });

    return { mnemonic, userId, deviceId: deviceResponse.deviceId };
  }

  /**
   * Authenticates with a passkey and creates a session:
   *   1. POST /challenge → server returns discoverable-credential options
   *      (empty allowCredentials so the browser shows all authenticators,
   *      including password manager extensions).
   *   2. Browser produces an assertion.
   *   3. POST /login with the assertion → server looks up the device by
   *      credential ID, verifies, returns `{ sessionChallenge, deviceId }`.
   *   4. SDK generates an ephemeral session keypair, signs a session-binding
   *      JWS (session pubkey in the JWK header and sessionChallenge claim).
   *   5. POST /session → server verifies PoP, persists the session row,
   *      returns `{ sessionId, expiresAt }`.
   */
  async login(): Promise<SessionInfo> {
    this.ensureInitialized();

    const challengeResponse = await this.apiClient.auth.requestChallenge();
    const assertionOptions = requestOptionsFromServer(challengeResponse.options);
    const assertion = await getPasskeyAssertion(assertionOptions);

    const loginResponse = await this.apiClient.auth.login({ assertion });

    const sessionKeyPair = await generateSessionSigningKeypair();
    const sessionBinding = await signSessionBindingJWS(
      { sessionChallenge: loginResponse.sessionChallenge },
      sessionKeyPair.privateKey,
      sessionKeyPair.publicKey
    );
    const sessionResponse = await this.apiClient.auth.createSession({ sessionBinding });

    this.session = {
      sessionId: sessionResponse.sessionId,
      userId: sessionResponse.userId,
      deviceId: loginResponse.deviceId,
      expiresAt: sessionResponse.expiresAt,
      sessionPrivateKey: sessionKeyPair.privateKey,
      sessionPublicKey: sessionKeyPair.publicKey,
    };
    await this.sessionKeys.save({
      sessionId: sessionResponse.sessionId,
      privateKey: sessionKeyPair.privateKey,
      publicKey: sessionKeyPair.publicKey,
    });
    this.notifySessionChange();

    return {
      sessionId: sessionResponse.sessionId,
      userId: sessionResponse.userId,
      deviceId: loginResponse.deviceId,
      expiresAt: sessionResponse.expiresAt,
    };
  }

  /**
   * Recovers an account using the mnemonic. Server looks up the user by the
   * derived root public key and issues a registration challenge for a new
   * device. The returned userId matches the original; the deviceId is new.
   */
  async recoverIdentity(mnemonic: string): Promise<RecoverIdentityResult> {
    this.ensureInitialized();
    if (!isWebAuthnSupported()) {
      throw new NymityError(ERROR_MESSAGES.WEB_AUTHN_NOT_SUPPORTED, ErrorCodes.INVALID_INPUT);
    }

    const rootKeySet = await deriveRootKeysFromMnemonic(mnemonic);
    const rootPublicKey = toBase64(rootKeySet.signing.publicKey);

    // Resolve the account before prompting for a passkey. A 404 means the
    // mnemonic matches no account; surfacing it here avoids minting an orphan
    // credential in the authenticator for a wrong recovery phrase.
    let recoverResponse: Awaited<ReturnType<typeof this.apiClient.auth.recoverAccount>>;
    try {
      recoverResponse = await this.apiClient.auth.recoverAccount({ rootPublicKey });
    } catch (error) {
      if (error instanceof NymityError && error.httpStatus === 404) {
        throw new NymityError(ERROR_MESSAGES.NO_ACCOUNT_FOR_MNEMONIC, ErrorCodes.INVALID_INPUT);
      }
      throw error;
    }
    const { userId, options } = recoverResponse;

    const passkeyOptions = creationOptionsFromServer(options);
    const passkeyResponse = await createPasskey(passkeyOptions);
    const challengeB64Url = extractChallenge(passkeyOptions);
    const rootSignature = await signDeviceBindingJWS(
      {
        purpose: 'recover-device',
        userId,
        credentialId: passkeyResponse.id,
        challenge: challengeB64Url,
        attestationHash: await sha256Base64Url(passkeyResponse.response.attestationObject),
      },
      rootKeySet.signing.privateKey,
      this.backendUrl
    );

    const deviceResponse = await this.apiClient.auth.registerDevice({
      userId,
      registrationResponse: passkeyResponse,
      rootSignature,
      deviceName: this.defaultDeviceName ?? this.guessDeviceName(),
    });

    return { userId, deviceId: deviceResponse.deviceId };
  }

  async recoverAndLogin(mnemonic: string): Promise<SessionInfo> {
    await this.recoverIdentity(mnemonic);
    return this.login();
  }

  /**
   * Reads the active session, throwing NO_KEYS if it is absent. Used after an
   * await, where a concurrent logout/revoke may have cleared it in the gap.
   */
  private requireActiveSession(): ActiveSession {
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    return this.session;
  }

  private async signWithSessionKey(payload: Record<string, unknown>): Promise<string> {
    this.ensureInitialized();
    return ApiClient.signRequest(payload, this.requireActiveSession().sessionPrivateKey);
  }

  /**
   * Returns headers that authenticate a specific request to the integrator's own backend.
   * The backend validates them by forwarding to the Nymity server's
   * POST /api/sessions/verify endpoint.
   *
   * Every call generates a fresh nonce and signature, do not cache or reuse the result.
   * `url` is the request URL including any query string; a relative URL resolves
   * against the page URL. The headers are valid only for that method and URL.
   */
  async getSessionHeaders(method: string, url: string): Promise<Record<string, string>> {
    this.ensureInitialized();
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const htu = this.resolveHtu(url);
    this.clearIfExpired();
    const { sessionId } = this.requireActiveSession();
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const htm = method.toUpperCase();
    const signature = await this.signWithSessionKey({ htm, htu, iat, jti, sessionId });
    return {
      [HTTP_HEADERS.AUTHORIZATION]: `${SESSION_AUTH_SCHEME} ${sessionId}`,
      [HTTP_HEADERS.SESSION_NONCE]: jti,
      [HTTP_HEADERS.SESSION_TIMESTAMP]: String(iat),
      [HTTP_HEADERS.SESSION_SIGNATURE]: signature,
    };
  }

  async logout(): Promise<void> {
    this.ensureInitialized();
    if (!this.session) {
      return;
    }
    const { sessionId, sessionPrivateKey } = this.session;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const htu = this.backendHtu(`${API_ENDPOINTS.SESSIONS.REVOKE}/${sessionId}`);
    const signature = await ApiClient.signRequest(
      { htm: 'DELETE', htu, iat, jti, sessionId },
      sessionPrivateKey
    );
    // Clear local state only after the server confirms revocation. If the call
    // throws, the session stays intact (the user is still logged in) and the
    // error propagates so the caller can surface it and retry.
    await this.apiClient.sessions.revokeSession(sessionId, sessionId, iat, signature, jti);
    await this.endSession(sessionId);
  }

  async getDevices(): Promise<DeviceInfo[]> {
    this.ensureInitialized();
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const { sessionId } = this.session;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const signature = await this.signWithSessionKey({
      htm: 'GET',
      htu: this.backendHtu(API_ENDPOINTS.DEVICES.LIST),
      iat,
      jti,
      sessionId,
    });
    const response = await this.apiClient.devices.getDevices(sessionId, iat, signature, jti);
    return response.devices;
  }

  /**
   * Revokes a device using the root key derived from the mnemonic.
   * `userId` and `credentialId` are available from `createIdentity`, `recoverIdentity`,
   * or a prior `getDevices()` call.
   */
  async revokeDevice(
    deviceId: string,
    mnemonic: string,
    userId: string,
    credentialId: string
  ): Promise<void> {
    this.ensureInitialized();
    validateUuid(deviceId, 'deviceId');

    const rootKeySet = await deriveRootKeysFromMnemonic(mnemonic);
    const rootSignature = await signDeviceBindingJWS(
      { purpose: 'revoke-device', userId, credentialId, challenge: deviceId },
      rootKeySet.signing.privateKey,
      this.backendUrl
    );
    await this.apiClient.devices.revokeDevice(deviceId, rootSignature);

    // Revoking a device also revokes its sessions server-side; if it backed the
    // current session, that session is now dead, so clear local state.
    if (this.session?.deviceId === deviceId) {
      await this.endSession(this.session.sessionId);
    }
  }

  async getSessions(): Promise<SessionListItem[]> {
    this.ensureInitialized();
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const { sessionId } = this.session;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const signature = await this.signWithSessionKey({
      htm: 'GET',
      htu: this.backendHtu(API_ENDPOINTS.SESSIONS.LIST),
      iat,
      jti,
      sessionId,
    });
    const response = await this.apiClient.sessions.getSessions(sessionId, iat, signature, jti);
    return response.sessions.map(
      (s): SessionListItem => ({
        id: s.id,
        deviceId: s.deviceId,
        createdAt: s.createdAt,
        lastUsedAt: s.lastUsedAt,
        expiresAt: new Date(s.expiresAt).getTime(),
        isCurrent: s.isCurrent,
      })
    );
  }

  async revokeSession(targetSessionId: string): Promise<void> {
    this.ensureInitialized();
    validateUuid(targetSessionId, 'targetSessionId');
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const { sessionId } = this.session;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const htu = this.backendHtu(`${API_ENDPOINTS.SESSIONS.REVOKE}/${targetSessionId}`);
    const signature = await this.signWithSessionKey({ htm: 'DELETE', htu, iat, jti, sessionId });
    await this.apiClient.sessions.revokeSession(targetSessionId, sessionId, iat, signature, jti);
    if (targetSessionId === sessionId) {
      await this.endSession(sessionId);
    }
  }

  /**
   * Revokes every active session for the current user across all devices,
   * including this one. Devices remain registered so the user can log back
   * in with any of their passkeys. The current session is cleared and
   * `onSessionChange` fires with null.
   */
  async revokeAllSessions(): Promise<void> {
    this.ensureInitialized();
    if (!this.session) {
      throw new NymityError(ERROR_MESSAGES.NO_ACTIVE_SESSION, ErrorCodes.NO_KEYS);
    }
    const { sessionId } = this.session;
    const iat = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();
    const signature = await this.signWithSessionKey({
      htm: 'DELETE',
      htu: this.backendHtu(API_ENDPOINTS.SESSIONS.LIST),
      iat,
      jti,
      sessionId,
    });
    await this.apiClient.sessions.revokeAllSessions(sessionId, iat, signature, jti);
    await this.endSession(sessionId);
  }

  /**
   * Returns information about the active session, or null if logged out or the
   * session has passed its expiry. The session private key is intentionally not
   * exposed.
   */
  getSession(): SessionInfo | null {
    this.clearIfExpired();
    if (!this.session) return null;
    return {
      sessionId: this.session.sessionId,
      userId: this.session.userId,
      deviceId: this.session.deviceId,
      expiresAt: this.session.expiresAt,
    };
  }

  isSessionExpired(): boolean {
    if (!this.session) {
      return true;
    }
    return Date.now() > this.session.expiresAt;
  }

  /**
   * Drops the in-memory session once it is past expiry and notifies subscribers.
   * Clears before notifying so the re-entrant getSession() inside
   * notifySessionChange() observes the null state and does not recurse.
   */
  private clearIfExpired(): void {
    if (this.session && Date.now() > this.session.expiresAt) {
      this.session = null;
      this.notifySessionChange();
    }
  }

  private guessDeviceName(): string {
    if (typeof navigator === 'undefined') {
      return 'Unknown Device';
    }
    const ua = navigator.userAgent;
    const match = UA_HINTS.find(([token]) => ua.includes(token));
    return match ? match[1] : 'Unknown Device';
  }
}
