# API reference

---

## Setup

### `new Nymity(options)`

Creates a Nymity instance. One instance per app.

```ts
const nymity = new Nymity({
  backendUrl: 'https://your-nymity-server.example.com',
});
```

**Parameters**

| Name                | Type     | Required | Description                                                                                       |
|---------------------|----------|----------|---------------------------------------------------------------------------------------------------|
| `backendUrl`        | `string` | yes      | Base URL of your Nymity server                                                                   |
| `defaultDeviceName` | `string` | no       | Human-readable name for newly registered devices. If omitted, the SDK guesses from the user agent |
| `apiClientOptions`  | `object` | no       | Low-level HTTP client options: `timeout` (ms), `retryAttempts` (see [Retries](#retries))         |

---

### `nymity.init()`

Marks the instance as initialized. Must be called before any method that touches identity or session state; those throw `NOT_INITIALIZED` if called first. The exception is `onSessionChange()`, which is designed to be registered before `init()` so you do not miss the initial session transition.

```ts
nymity.init();
```

Returns: `void`

---

### `nymity.onSessionChange(callback)`

Registers a callback that fires on every session transition. The callback is **not** invoked on registration with the current state - it only fires on subsequent transitions. Register it before your first `restoreSession()`/`login()` call so you do not miss that first transition.

Only one callback is held: calling `onSessionChange` again replaces the previous callback rather than adding a second subscriber. Register it once.

```ts
nymity.onSessionChange(session => {
  if (session) {
    // logged in
  } else {
    // logged out
  }
});
```

Fires on: `login()` (on success), `logout()`, `restoreSession()` (on success only - a failed restore throws 
`NO_KEYS` and does not fire), `revokeAllSessions()`, `revokeSession()`/`revokeDevice()` when the revoked session or device is the current one, with `null` when the server answers a signed request with a 401 (the session was revoked or expired elsewhere), and lazily with `null` the first time `getSession()` is called after the in-memory session has passed its expiry.

**Parameters**

| Name       | Type                                     | Description                       |
|------------|------------------------------------------|-----------------------------------|
| `callback` | `(session: SessionInfo \| null) => void` | Called with the new session state |

Returns: `void`

---

## Identity

### `nymity.createIdentity()`

Creates a new user identity. Generates a 12-word mnemonic, derives a root keypair, and registers a passkey on the current device. Does not create a session - call `login()` afterward to authenticate.

```ts
const { mnemonic, userId, deviceId } = await nymity.createIdentity();
// show mnemonic to user - it will not be shown again
```

Returns: `Promise<CreateIdentityResult>`

Throws:
- `NOT_INITIALIZED` - `init()` was not called
- `INVALID_INPUT` - WebAuthn is not supported, or the user cancelled the passkey prompt
- `CRYPTOGRAPHY_ERROR` - passkey creation failed
- `API_ERROR` - server error (check `httpStatus`)

---

### `nymity.recoverIdentity(mnemonic)`

Recovers an existing identity on a new device using the 12-word recovery phrase. Registers the current device's passkey under the existing account. Does not create a session - call `login()` after.

The server lists the account's active passkeys in the registration options, so an authenticator that already holds one of them (for example a passkey synced through a password manager) refuses to create a duplicate or overwrite it. `recoverIdentity()` then throws `INVALID_INPUT`, and the user should sign in with `login()` instead.

```ts
await nymity.recoverIdentity(words.join(' '));
const session = await nymity.login();
```

**Parameters**

| Name       | Type     | Description                  |
|------------|----------|------------------------------|
| `mnemonic` | `string` | 12 words separated by spaces |

Returns: `Promise<RecoverIdentityResult>`

Throws:
- `NOT_INITIALIZED`
- `INVALID_INPUT` - invalid mnemonic phrase, no account matches the mnemonic, WebAuthn is not supported, the user cancelled the passkey prompt, or the authenticator already holds a passkey for this account (sign in with it instead)
- `CRYPTOGRAPHY_ERROR` - passkey creation failed
- `API_ERROR` - server error

A wrong or unknown recovery phrase throws `INVALID_INPUT` before any passkey prompt, so no orphan credential is created in the authenticator.

---

### `nymity.recoverAndLogin(mnemonic)`

Convenience method that calls `recoverIdentity()` then `login()` in sequence.

**Parameters**

| Name       | Type     | Description                  |
|------------|----------|------------------------------|
| `mnemonic` | `string` | 12 words separated by spaces |

Returns: `Promise<SessionInfo>`

Throws: same as `recoverIdentity()` and `login()`

---

## Authentication

### `nymity.login()`

Authenticates with the registered passkey on this device. Prompts the user to verify with biometric or PIN, generates a non-extractable session keypair, binds it to the server, and stores it in IndexedDB so the session can be restored after a reload.

```ts
const session = await nymity.login();
```

Returns: `Promise<SessionInfo>`

Throws:
- `NOT_INITIALIZED`
- `INVALID_INPUT` - WebAuthn is not supported, or the user cancelled the passkey prompt
- `CRYPTOGRAPHY_ERROR` - passkey assertion failed
- `API_ERROR` - challenge request or login request failed

---

### `nymity.logout()`

Revokes the current session on the server, then clears local state and fires `onSessionChange(null)`. Local state is cleared **only after** the server confirms revocation. If the server call fails, the error is thrown and the session is left intact: the user stays logged in. Nothing is hidden: handle the error and decide whether to retry (calling `logout()` again). Await success before showing a logged-out UI.

No-op if not logged in.

```ts
try {
  await nymity.logout();
  // logged out: server session revoked, session key deleted
} catch (err) {
  // still logged in: revocation did not complete; surface and offer retry
}
```

Returns: `Promise<void>`

Throws:
- `NOT_INITIALIZED`
- `API_ERROR` - server revocation failed; the session is unchanged (still logged in)

---

### `nymity.restoreSession()`

Restores a session after a page reload using the session ID and keypair stored in IndexedDB at login. It makes one signed `GET /api/sessions/current` request to confirm the session is still live. The session keeps the same key; no new key is generated. Throws `NO_KEYS` without contacting the server when nothing is stored (site data cleared, or IndexedDB unavailable), in which case the user logs in again. Concurrent calls within a page are single-flighted (they share one request), so calling it more than once is safe.

In React, a `useRef` guard is optional: it avoids a redundant second call under Strict Mode double-invocation:

```ts
const restored = useRef(false);

useEffect(() => {
  if (restored.current) return;
  restored.current = true;
  nymity.restoreSession().catch(() => {});
}, []);
```

Returns: `Promise<void>`

Throws:
- `NOT_INITIALIZED`
- `NO_KEYS` - no stored session, or the server says it was expired or revoked
- `CLOCK_SKEW` - device clock is too far off the server's; the stored session is kept
- `API_ERROR` - network failure or server error; the stored session is kept

---

## Session

### `nymity.getSession()`

Returns the current session info, or `null` if not authenticated. Synchronous. If the in-memory session has passed its expiry, it is cleared on this call: `getSession()` returns `null` and `onSessionChange` fires once with `null`.

```ts
const session = nymity.getSession();
if (session) {
  console.log(session.userId);
}
```

Returns: `SessionInfo | null`

---

### `nymity.isSessionExpired()`

Returns `true` if the current session has passed its expiry time, or if there is no session. Synchronous.

Returns: `boolean`

---

### `nymity.getSessionHeaders(method, url)`

Returns signed headers to attach to an authenticated request to your backend. The signature covers the method and the full URL (host, path, and query string), so the headers are only valid for that exact request. The request body is not covered.

```ts
const url = 'https://api.example.com/api/feed?page=2';
const headers = await nymity.getSessionHeaders('GET', url);
const res = await fetch(url, { headers });
```

Throws `NO_KEYS` once the session has passed its expiry; the user logs in again. Do not cache the result - each call generates a fresh signature with a unique nonce.

Your backend validates these headers by forwarding them to the Nymity server's `POST /api/sessions/verify` endpoint, which returns the authenticated `userId` on success. See [getting started, section 7](./getting-started.md#7-make-authenticated-requests) for a full example.

**Parameters**

| Name     | Type     | Description                                                  |
|----------|----------|--------------------------------------------------------------|
| `method` | `string` | HTTP method of the request (`GET`, `POST`, etc.)             |
| `url`    | `string` | URL of the request, including any query string. A relative URL resolves against the page URL |

Returns: `Promise<Record<string, string>>`

Throws:
- `NOT_INITIALIZED`
- `NO_KEYS` - no active session, or the session has expired

---

## Devices

### `nymity.getDevices()`

Returns the list of active devices registered to the current user.

Returns: `Promise<DeviceInfo[]>`

Throws:
- `NOT_INITIALIZED`
- `NO_KEYS` - not logged in
- `CLOCK_SKEW` - device clock is too far off the server's
- `API_ERROR` - network failure or server error

---

### `nymity.revokeDevice(deviceId, mnemonic, userId, credentialId)`

Revokes a device and all its active sessions atomically. Authorized entirely by the recovery mnemonic (a root-key signature), so it does **not** require an active session - a user who has lost access to all their sessions can still revoke a device. Revoking the current device clears local state and fires `onSessionChange`.

```ts
await nymity.revokeDevice(device.id, mnemonic, session.userId, device.credentialId);
```

**Parameters**

| Name           | Type     | Description                                                     |
|----------------|----------|-----------------------------------------------------------------|
| `deviceId`     | `string` | From `getDevices()`                                             |
| `mnemonic`     | `string` | 12 words separated by spaces                                    |
| `userId`       | `string` | From `getSession()`, `createIdentity()`, or `recoverIdentity()` |
| `credentialId` | `string` | From `getDevices()`                                             |

Returns: `Promise<void>`

Throws:
- `NOT_INITIALIZED`
- `INVALID_INPUT` - invalid mnemonic phrase, or `deviceId` is not a UUID
- `INVALID_SIGNATURE` - the mnemonic does not match this account (root signature rejected)
- `API_ERROR` - device not found or other server error

---

## Sessions

### `nymity.getSessions()`

Returns the list of active sessions for the current user across all devices.

Returns: `Promise<SessionListItem[]>`

Throws:
- `NOT_INITIALIZED`
- `NO_KEYS` - not logged in
- `CLOCK_SKEW` - device clock is too far off the server's
- `API_ERROR` - network failure or server error

---

### `nymity.revokeSession(sessionId)`

Revokes a single session without affecting the device's passkey. Revoking the current session clears local state and fires `onSessionChange`.

**Parameters**

| Name        | Type     | Description          |
|-------------|----------|----------------------|
| `sessionId` | `string` | From `getSessions()` |

Returns: `Promise<void>`

Throws:
- `NOT_INITIALIZED`
- `INVALID_INPUT` - `sessionId` is not a UUID
- `NO_KEYS` - not logged in
- `CLOCK_SKEW` - device clock is too far off the server's
- `API_ERROR` - network failure or server error

---

### `nymity.revokeAllSessions()`

Revokes every active session for the current user across all devices, including this one. Devices remain registered so the user can log back in with any of their passkeys. Clears local state and fires `onSessionChange` with `null`.

```ts
await nymity.revokeAllSessions();
```

Returns: `Promise<void>`

Throws:
- `NOT_INITIALIZED`
- `NO_KEYS` - not logged in
- `CLOCK_SKEW` - device clock is too far off the server's
- `API_ERROR` - network failure or server error

---

## Types

Types are exported from the main entry:

```ts
import type { SessionInfo, DeviceInfo, SessionListItem } from '@nymity/sdk';
```

### `NymityOptions`

```ts
type NymityOptions = {
  backendUrl: string;
  defaultDeviceName?: string;
  apiClientOptions?: {
    timeout?: number;
    retryAttempts?: number;
  };
};
```

### `SessionInfo`

```ts
type SessionInfo = {
  sessionId: string;
  userId: string;
  deviceId: string;
  expiresAt: number; // Unix timestamp (ms)
};
```

### `CreateIdentityResult`

```ts
type CreateIdentityResult = {
  mnemonic: string[];
  userId: string;
  deviceId: string;
};
```

### `RecoverIdentityResult`

```ts
type RecoverIdentityResult = {
  userId: string;
  deviceId: string;
};
```

### `DeviceInfo`

```ts
type DeviceInfo = {
  id: string;
  credentialId: string;
  deviceName: string | null;
  createdAt: string; // ISO 8601
  lastUsedAt: string | null; // ISO 8601
};
```

### `SessionListItem`

```ts
type SessionListItem = {
  id: string;
  deviceId: string;
  createdAt: string; // ISO 8601
  lastUsedAt: string | null; // ISO 8601
  expiresAt: number; // Unix timestamp (ms)
  isCurrent: boolean;
};
```

### `NymityError`

All SDK methods throw `NymityError` on failure.

```ts
class NymityError extends Error {
  code: ErrorCode;
  httpStatus?: number; // populated for API_ERROR only
}
```

### `ErrorCodes`

| Code                 | When it is thrown                                                                                                           |
|----------------------|-----------------------------------------------------------------------------------------------------------------------------|
| `NOT_INITIALIZED`    | Any method called before `init()`                                                                                           |
| `INVALID_INPUT`      | Invalid argument: unsupported WebAuthn, invalid mnemonic, no account matches the mnemonic, or a cancelled passkey prompt    |
| `CRYPTOGRAPHY_ERROR` | Key generation or signing failed                                                                                            |
| `NO_KEYS`            | No active session - not logged in, session expired, or revoked                                                              |
| `INVALID_SIGNATURE`  | The server rejected a signature: session, root-key (e.g. a mnemonic that does not match the account), or session binding    |
| `INVALID_CHALLENGE`  | The server rejected a challenge as invalid, expired, or already consumed                                                    |
| `API_ERROR`          | Server returned an error not covered by a more specific code - check `httpStatus`                                           |
| `CLOCK_SKEW`         | Device clock is more than 60s off the server's - signed requests are rejected until the user fixes their date/time settings |

### Retries

Network failures and 5xx responses are retried up to `retryAttempts` times (default 3) with backoff; other 4xx responses are not. A signed request carries a single-use nonce, so if an earlier attempt reached the server and only its response was lost (for example a gateway 502 or a dropped connection), the retry is rejected as a replay. The SDK then throws `API_ERROR` with no `httpStatus` and the message `The server already received this request but its response was lost: check the result before repeating it`. The session stays valid. The action may have taken effect, so check before repeating it: for example, call `getSessions()` after a failed `revokeSession()`.
