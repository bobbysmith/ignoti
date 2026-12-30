# Changelog

All notable changes to the Nymity packages and server image. Versions follow [Semantic Versioning](https://semver.org),
and every release ships `@nymity/sdk`, `@nymity/verify` and the `nymity/server` image at the same version.

## Unreleased

- The `nymity/server` image is published for `linux/arm64` as well as `linux/amd64`.

## 0.2.1

- `@nymity/sdk` ships `dist/THIRD_PARTY_LICENSES` with the license notices of the libraries bundled into it.

## 0.2.0

- Relicensed the server (`packages/server` and the `nymity/server` image) under AGPL-3.0-only. `@nymity/sdk` and
  `@nymity/verify` remain MIT.

## 0.1.1

- Recovery tells the authenticator which passkeys the account already has, so it no longer creates a duplicate or
  overwrites one. Before, recovering on a device that already held the account's passkey (for example one synced
  through iCloud Keychain, 1Password or Bitwarden) could replace that passkey and leave its device
  record unusable.
- `recoverIdentity()` and `recoverAndLogin()` throw `INVALID_INPUT` when the authenticator already holds a passkey
  for the account, telling the user to sign in with it instead.

## 0.1.0

First release.

### `@nymity/sdk`

- Create an identity with a passkey and a 12-word recovery phrase, then sign in with the passkey.
- Recover an identity from its recovery phrase and register a new passkey.
- Per-login Ed25519 session keys, stored non-extractable in IndexedDB, sign every API request, and the session
  survives page reloads.
- List and revoke sessions and devices.

### `@nymity/verify`

- Verify a signed request on your own backend by checking its session headers with the Nymity server's introspection
  endpoint.

### Server

- Fastify and Postgres server for registration, login, recovery, sessions and devices. It stores no email, phone number
  or other personal data.
- Single-use request nonces, timestamp checks and rate limiting.
- Docker Compose runs migrations before the server starts, and expired challenges, sessions and nonces are cleaned up on a schedule.
