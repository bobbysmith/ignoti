# Getting Started

This guide walks through deploying the Nymity server and integrating the client SDK into a web app. By the end you
will have working registration, login, and account recovery.

## Prerequisites

- Docker and Docker Compose
- A web app with a build step, ex. Vite, Next.js, etc.
- A modern browser with WebAuthn support (Chrome, Safari, Firefox, Edge)

---

## 1. Deploy the server

Download the Docker Compose file and configure it for your domain:

```bash
curl -O https://raw.githubusercontent.com/nymity/nymity/main/docker-compose.yml
curl -O https://raw.githubusercontent.com/nymity/nymity/main/.env.example
mv .env.example .env
```

Open `.env` and set at minimum:

```bash
# The hostname your frontend is served from, no scheme, no port
RP_ID=myapp.com

# The full origin your frontend is served from
RP_ORIGIN=https://myapp.com

# The public URL of this Nymity server, the same value you pass to the SDK as backendUrl
PUBLIC_URL=https://auth.myapp.com

# Secret your backend presents when it verifies sessions. Generate with: openssl rand -base64 32
INTROSPECTION_SECRET=
```

Start the stack:

```bash
docker compose up -d
```

Compose pulls the `nymity/server` image from Docker Hub. It is published for `linux/amd64` and `linux/arm64`. To pin
a version, add `NYMITY_IMAGE=nymity/server:v0.2.2` (or any released tag) to `.env`. The server starts on port `8787`.
Database migrations run automatically on first boot.

> **WebAuthn requires a secure context.** Your frontend must be served over HTTPS (the sole
> exception is `localhost` during development). Over plain HTTP on any other host the browser
> refuses to create or use passkeys.

> For a full list of configuration options see the [environment variable reference](https://github.com/nymity/nymity#self-hosting).

---

## 2. Install the SDK

```bash
npm install @nymity/sdk
```

---

## 3. Initialize

Create a single `Nymity` instance for your app and call `init()` before using any other method.

```ts
import { Nymity } from '@nymity/sdk';

export const nymity = new Nymity({
  backendUrl: 'https://auth.myapp.com', // must equal PUBLIC_URL
});

nymity.init();
```

`init()` is synchronous. Nothing is written to localStorage and no cookies are used. The only thing the SDK stores is
the session ID and its keypair, kept in IndexedDB. The private key is non-extractable: scripts can use it but cannot
read it.

---

## 4. Register a new user

`createIdentity()` generates a root keypair from a new mnemonic, registers it with the server, and prompts the user
to create a passkey.

```ts
const { userId, deviceId, mnemonic } = await nymity.createIdentity();
```

**The mnemonic is the user's only recovery path.** Present it to the user immediately and prompt them to store it
somewhere safe. Nymity never stores it - once this screen is dismissed, it cannot be retrieved.

```ts
// Example: show the mnemonic to the user before continuing
showMnemonicScreen(mnemonic); // your UI
```

---

## 5. Log in

`login()` requests a WebAuthn challenge from the server, prompts the user to authenticate with their passkey, and
establishes a session.

```ts
const { sessionId, expiresAt } = await nymity.login();
```

Call `restoreSession()` on page load to resume the session from the session ID and key stored in IndexedDB, no
passkey prompt needed. If the session has expired or been revoked, `restoreSession()` throws and `getSession()` returns `null`.

---

## 6. Handle returning users

On page load, call `restoreSession()` before rendering any authenticated UI. It loads the stored session ID and key
and makes one signed request to the server to confirm the session is still live, no passkey prompt needed. A session
keeps the same key for its whole life, and the server only accepts signatures from that key. If the stored key is
gone (site data cleared, or a browser that blocks IndexedDB), `restoreSession()` throws and the user logs in again.

```ts
nymity.init();

try {
  await nymity.restoreSession();
} catch {
  // no stored session, or session expired/revoked
}

const session = nymity.getSession();

if (session) {
  renderApp(session.userId);
} else {
  renderLoginScreen();
}
```

Concurrent `restoreSession()` calls within a page are single-flighted by the SDK: they share one request, so a React
StrictMode double-invoke makes only one call. The `useRef` guard below is therefore optional, it just avoids a second,
redundant call. Separate tabs restore independently and do not interfere with each other.

```tsx
const restored = useRef(false);

useEffect(() => {
  if (restored.current) return;
  restored.current = true;
  nymity.restoreSession().catch(() => {});
}, []);
```

`getSession()` returns `null` if there is no active session. This happens when:
- The user has never logged in on this device
- The session has expired
- The user logged out
- The browser's site data was cleared (storage wiped, incognito tab closed, device reset)

The last case is worth handling explicitly. The session key lives in the browser's IndexedDB. If the user clears site
data, switches browsers, or wipes the device, the key is gone and `restoreSession()` will throw `NO_KEYS`. The user is
not logged out from the server's perspective until that session expires or is revoked, but from the user's perspective
they need to authenticate again. Show your login UI and let them tap their passkey. No mnemonic needed unless they've
lost the device entirely.

```ts
try {
  await nymity.restoreSession();
} catch (err) {
  if (err instanceof NymityError && err.code === ErrorCodes.NO_KEYS) {
    // no stored session, or the server rejected it: prompt for passkey
    renderLoginScreen();
    return;
  }
  throw err;
}
```

---

## 7. Make authenticated requests

All requests to your backend that require authentication must include a session signature. Use `getSessionHeaders()`
to get pre-built headers to attach to each request.

```ts
const url = 'https://api.myapp.com/api/protected?page=2';
const headers = await nymity.getSessionHeaders('GET', url);

const response = await fetch(url, { headers });
```

The session key signs a short-lived timestamp on every call. A stolen session ID alone cannot be replayed - the
attacker would also need the session private key.

The `method` and `url` you pass to `getSessionHeaders()` are baked into the signature: host, path, and query
string. The headers are only valid for that exact request, so sign the same URL you fetch. A relative URL
resolves against the page URL, the same way `fetch` resolves it. The request body is not covered by the
signature.

### Verify on your backend

Your backend validates the headers with the `@nymity/verify` package, which forwards them to your Nymity
server's verification endpoint. Nymity runs the full check - signature, session state, timestamp window, and
nonce replay - and tells you who the request came from.

```bash
npm install @nymity/verify
```

```ts
import { NymityVerifier } from '@nymity/verify';

const verifier = new NymityVerifier({
  serverUrl: 'https://auth.myapp.com',
  // The public URL of this backend, as the browser addresses it
  publicUrl: 'https://api.myapp.com',
  // The Nymity server's INTROSPECTION_SECRET
  introspectionSecret: process.env.INTROSPECTION_SECRET,
});

// Express: protect routes with one line
app.use('/api', verifier.expressMiddleware());

app.get('/api/feed', (req, res) => {
  // req.nymity = { sessionId, userId, deviceId, expiresAt }
  res.json({ feed: loadFeedFor(req.nymity.userId) });
});
```

Fastify users get a preHandler instead:

```ts
app.get('/feed', { preHandler: [verifier.fastifyPreHandler()] }, async req => {
  return { feed: await loadFeedFor(req.nymity.userId) };
});
```

For other frameworks, call `verifier.verify({ method, url, headers })` directly, where `url` is the request
path and query string, starting with `/` (it throws a `TypeError` for a full URL) - it returns
`{ valid: true, userId, deviceId, sessionId, expiresAt }` or `{ valid: false, error }`.

Under the hood this is one POST to your Nymity server's `POST /api/sessions/verify` endpoint
(RFC 7662-style introspection), so it works from any language - send `Authorization: Bearer <INTROSPECTION_SECRET>`,
forward `{ method, url, authorization, nonce, timestamp, signature }` and read the same JSON back. `url` is the full URL the client requested, built
from your backend's configured public URL plus the request path and query. Do not build it from the `Host`
header, which the sender controls.

Two rules:

- **Verify each request exactly once.** The nonce is consumed on verification; a second verify of the same
  headers returns `session_nonce_used`. Don't retry a verification call that already returned a result.
- **Do not cache a `valid: true` result across requests.** Every request carries a fresh signature; the
  verification is per-request by design.

---

## 8. Recover an account

If a user loses access to their device, they can register a new one using their mnemonic.

```ts
const mnemonic = promptUserForMnemonic(); // your UI

const { userId, deviceId } = await nymity.recoverIdentity(mnemonic);
```

Recovery registers a new passkey for the existing account. The `userId` returned is the same as the original - the
account is preserved.

Recovery is only for a device that has no passkey for the account. Passkeys saved in a syncing password manager
(iCloud Keychain, 1Password, Bitwarden) already reach the user's other devices, so on those the user
signs in with `login()` instead. If they recover anyway, the server tells the authenticator which passkeys the
account already has, the authenticator refuses to create a duplicate or overwrite one, and `recoverIdentity()`
throws `INVALID_INPUT`. Show the error's message, which tells the user to sign in, or switch to your sign-in screen:

```ts
try {
  await nymity.recoverAndLogin(mnemonic);
} catch (err) {
  if (err instanceof NymityError && err.code === ErrorCodes.INVALID_INPUT) {
    showError(err.message); // e.g. "...already has a passkey for this account: sign in with it instead"
  }
}
```

---

## 9. Manage devices

List all active devices for the authenticated user:

```ts
const devices = await nymity.getDevices();
// [{ id, credentialId, deviceName, createdAt, lastUsedAt }, ...]
```

Revoke a device using the mnemonic. This immediately invalidates all sessions on that device:

```ts
await nymity.revokeDevice(deviceId, mnemonic, userId, credentialId);
```

`userId` comes from `getSession()`, `createIdentity()`, or `recoverIdentity()`. `deviceId` and `credentialId` come from
`getDevices()`.

---

## 10. Manage sessions

List all active sessions for the authenticated user:

```ts
const sessions = await nymity.getSessions();
// [{ id, deviceId, createdAt, lastUsedAt, expiresAt, isCurrent }, ...]
```

Revoke a specific session without revoking the device:

```ts
await nymity.revokeSession(targetSessionId);
```

Revoking the current session is equivalent to logging out - the in-memory session is cleared automatically.

---

## 11. Logout

```ts
try {
  await nymity.logout();
  renderLoginScreen();
} catch (err) {
  // logout did not complete, the user is still logged in
  showLogoutFailed(); // your UI: surface it, let them retry
}
```

The session is revoked server-side, and only then is the session key deleted and `onSessionChange(null)` fired. If the server call fails, the error is thrown and the session is left intact and the
user stays logged in. Nymity does not hide the failure or clear state optimistically; handle the error and retry if
you want. Only treat the user as logged out after `logout()` resolves.

---

## Error handling

All SDK methods throw a `NymityError` on failure. Each error has a `code` property for programmatic handling.

```ts
import { NymityError, ErrorCodes } from '@nymity/sdk';

try {
  await nymity.login();
} catch (err) {
  if (err instanceof NymityError) {
    switch (err.code) {
      case ErrorCodes.NO_KEYS:
        // no active session
        break;
      case ErrorCodes.API_ERROR:
        // server rejected the challenge or login (check err.httpStatus)
        break;
      default:
        // unexpected error
    }
  }
}
```