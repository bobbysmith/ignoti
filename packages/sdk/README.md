# @nymity/sdk

Browser SDK for [Nymity](https://github.com/nymity/nymity), self-hosted authentication with passkeys and no
personal data. Users register with a passkey and a 12-word recovery phrase. There is no email, phone number, or
password, and no OAuth provider.

The SDK talks to an Nymity server you host. See the
[getting started guide](https://github.com/nymity/nymity/blob/main/docs/getting-started.md) to deploy one.

## Install

```bash
npm install @nymity/sdk
```

## Usage

```ts
import { ErrorCodes, Nymity, NymityError } from '@nymity/sdk';

export const nymity = new Nymity({
  backendUrl: 'https://auth.example.com', // must equal the server's PUBLIC_URL
});
nymity.init();
```

**Register.** Creates a root key from a new recovery phrase and prompts for a passkey. Show the phrase to the user
right away: it is their only way to recover the account, and it is never stored.

```ts
const { userId, deviceId, mnemonic } = await nymity.createIdentity();
```

**Log in.** Prompts for the passkey and starts a session.

```ts
const { sessionId, userId, expiresAt } = await nymity.login();
```

**Resume on page load.** Uses the session kept in IndexedDB, with no passkey prompt.

```ts
try {
  await nymity.restoreSession();
} catch (err) {
  if (err instanceof NymityError && err.code === ErrorCodes.NO_KEYS) {
    // no live session on this browser: show the login screen
  }
}
const session = nymity.getSession(); // null when logged out
```

**Call your backend.** Each request is signed with the session key, bound to its method and full URL.

```ts
const url = 'https://api.example.com/api/feed?page=2';
const response = await fetch(url, { headers: await nymity.getSessionHeaders('GET', url) });
```

Verify these headers on your backend with [`@nymity/verify`](https://www.npmjs.com/package/@nymity/verify).

**Recover on a new device.** Registers a new passkey with the recovery phrase and logs in.

```ts
await nymity.recoverAndLogin(mnemonic);
```

The SDK also lists and revokes devices and sessions: `getDevices()`, `revokeDevice()`, `getSessions()`,
`revokeSession()`, `revokeAllSessions()`, and `logout()`. See the
[API reference](https://github.com/nymity/nymity/blob/main/docs/api-reference.md).

## Storage and security

The SDK stores only the session ID and its keypair, in IndexedDB. The private key is non-extractable: scripts can
sign with it but cannot read or copy it. No cookies, no localStorage.

That also means script injected into your page can use the session while the page is open, so protect your app
against XSS with a Content-Security-Policy. See
[docs/security.md](https://github.com/nymity/nymity/blob/main/docs/security.md).

Requires a browser with WebAuthn and Ed25519 in Web Crypto.

## License

MIT
