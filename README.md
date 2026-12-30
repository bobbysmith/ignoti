# Nymity

[![CI](https://github.com/nymity/nymity/actions/workflows/ci.yml/badge.svg)](https://github.com/nymity/nymity/actions/workflows/ci.yml) [![License: AGPL-3.0 server, MIT SDK](https://img.shields.io/badge/License-AGPL--3.0%20server%20%7C%20MIT%20SDK-blue.svg)](./LICENSE) [![npm](https://img.shields.io/npm/v/@nymity/sdk)](https://www.npmjs.com/package/@nymity/sdk)

**A free, open-source, self-hosted authentication platform. A privacy-first alternative to auth that treats your users as the product.**

Nymity gives builders complete auth without writing it and gives their users complete control without surrendering
their identity to a third party. No email. No phone number. No OAuth middleman. No PII stored anywhere.

Try it at [nymity-demo.vercel.app](https://nymity-demo.vercel.app).

---

## What it is

Nymity is two things working together:

- **A backend server** - pre-built and ready to deploy. You host it, you own it. Your users' data never leaves your
  infrastructure.
- **A client SDK** (`@nymity/sdk`) - drop it into your app, point it at your server, and you have full auth.

The result is the same experience your users expect from "Sign in with Google" - one tap to register, one tap to log
back in, but built on passkeys and cryptographic keys instead of a social account. No passwords. No email
verification. Nothing to phish.

---

## How it works

Nymity uses a three-layer identity system:

**Root identity (your mnemonic)**
A 12-word phrase derived into an Ed25519 keypair. Never stored anywhere - not on the server, not in the SDK. Used
only for account recovery and high-stakes operations like revoking a device. Lose the phrase, lose the account. Keep
it like a private key.

**Device identity (your passkey)**
A WebAuthn passkey bound to the user's authenticator - Touch ID, Face ID, Windows Hello, a hardware key.
Hardware-backed, phishing-resistant. This is how users log in day to day.

**Session identity (ephemeral)**
An Ed25519 keypair generated in the browser at login. Every subsequent API request is signed with the session private
key. A stolen session ID alone cannot be replayed - the attacker would also need the private key, which is
non-extractable: scripts can sign with it but cannot read or copy it. The session survives page reloads because the
key and session ID are kept in the browser's IndexedDB. No cookies are used.

The server stores only opaque public keys and UUIDs. No email, no phone, no OAuth token, no PII of any kind.

---

## Who it's for

Builders whose users care about privacy. If you're building for people who use Signal instead of WhatsApp, Proton
instead of Gmail, or who just don't want to hand their identity to Google to use your app, Nymity is the auth you want.

---

## Getting started

For a full walkthrough see [docs/getting-started.md](./docs/getting-started.md).

**1. Deploy the server**

Nymity ships as a Docker image, `nymity/server` on Docker Hub. The included `docker-compose.yml` pulls it, starts
it with a Postgres database, and runs migrations automatically on first boot. Set `NYMITY_IMAGE` in `.env` to pin
a version, for example `NYMITY_IMAGE=nymity/server:v0.1.0`.

```bash
curl -O https://raw.githubusercontent.com/nymity/nymity/main/docker-compose.yml
curl -O https://raw.githubusercontent.com/nymity/nymity/main/.env.example

# Set RP_ID, RP_ORIGIN, PUBLIC_URL, and INTROSPECTION_SECRET - see Environment variables below
cp .env.example .env

docker compose up -d
```

The server listens on port `8787` by default. From a clone of this repository, `docker compose up -d --build` builds
the image from source instead.

**2. Install the client SDK**

```bash
npm install @nymity/sdk
```

**3. Initialize in your app**

```ts
import { Nymity } from '@nymity/sdk';

const nymity = new Nymity({
  backendUrl: 'https://your-nymity-server.example.com',
});

// Register a new user
const { userId, deviceId, mnemonic } = await nymity.createIdentity();

// Log in
const { sessionId, expiresAt } = await nymity.login();

// Sign authenticated requests
const headers = await nymity.getSessionHeaders('GET', 'https://api.example.com/api/feed');
```

---

## Architecture

```
Your app (browser)      Nymity server (you host this)      Your Postgres DB
──────────────────      ──────────────────────────────      ────────────────
nymity SDK        -->     Fastify and auth routes     -->     users
                          WebAuthn verification               devices
                          Ed25519 session signing             sessions
                          Rate limiting and CORS              challenges
```

The SDK handles all cryptography client-side. The server handles verification, challenge issuance, and session
management. Your database stores only public keys and opaque identifiers.

---

## Self-hosting

Nymity is designed to be self-hosted. User identity data lives in your Postgres database, under your control, in
your infrastructure. Nymity never has access to it.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/nymity/nymity) [![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template?template=https://github.com/nymity/nymity)

`fly.toml` and `render.yaml` set `TRUST_PROXY=1` for you. `railway.toml` only holds build and deploy settings, so
on Railway add `TRUST_PROXY=1` to the service variables yourself (Railway's edge adds one `X-Forwarded-For` hop).
Without it, every client reaches the server from the proxy's address and shares one rate-limit bucket, so one
caller can lock everyone out of login. Rate-limit counters live in each process's memory, so with several instances
add a shared limit at your load balancer or proxy (see [docs/security.md](./docs/security.md)).

**Environment variables:**

| Variable                | Required | Default                 | Description                                                                                                                                                                                                                                                                   |
|-------------------------|----------|-------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `DATABASE_URL`          | Yes      | -                       | Postgres connection string.                                                                                                                                                                                                                                                   |
| `RP_ID`                 | Yes      | `localhost`             | WebAuthn relying party ID - the hostname of your app, no scheme or port, ex. `mycoolapp.com`.                                                                                                                                                                                 |
| `PUBLIC_URL`            | Yes      | `http://localhost:8787` | Public base URL of this server, the same value the SDK uses as `backendUrl`. Session request signatures cover the full URL, so a mismatch rejects every signed request with `invalid_session_signature`.                                                                      |
| `INTROSPECTION_SECRET`  | Yes      | -                       | Secret your backend sends as a bearer token to `POST /api/sessions/verify` (the verifier's `introspectionSecret`). At least 32 characters; generate with `openssl rand -base64 32`. The server does not start without it.                                                     |
| `INTROSPECTION_SECRET_PREVIOUS`| No       | -                       | Previous secret, still accepted while you rotate `INTROSPECTION_SECRET`.                                                                                                                                                                                                      |
| `RP_NAME`               | No       | `Nymity`                | Display name shown to users in passkey dialogs.                                                                                                                                                                                                                               |
| `RP_ORIGIN`             | Yes      | `http://localhost:5173` | Allowed origin(s). Must match your frontend exactly (scheme and host and port). Comma-separated for multiple origins.                                                                                                                                                         |
| `CHALLENGE_TTL_SECONDS` | No       | `300` (5 min)           | How long a WebAuthn challenge stays valid. Min: 30, max: 3600.                                                                                                                                                                                                                |
| `SESSION_TTL_SECONDS`   | No       | `86400` (24 hr)         | How long a session stays valid. Min: 60, max: 2592000 (30 days).                                                                                                                                                                                                              |
| `DB_PREPARE`            | No       | `true`                  | Set to `false` when using a transaction pooler that does not support prepared statements.                                                                                                                                                                                     |
| `PORT`                  | No       | `8787`                  | Port the server listens on.                                                                                                                                                                                                                                                   |
| `HOST`                  | No       | `0.0.0.0`               | Network interface to bind to.                                                                                                                                                                                                                                                 |
| `LOG_LEVEL`             | No       | `info`                  | Log verbosity. One of: `fatal`, `error`, `warn`, `info`, `debug`, `trace`.                                                                                                                                                                                                    |
| `GC_INTERVAL_SECONDS`   | No       | `3600` (1 hr)           | Interval for the in-process cleanup of expired challenges, nonces, and old sessions. `0` disables it (use an external scheduler instead). Max: 86400.                                                                                                                         |
| `TRUST_PROXY`           | No       | `false`                 | X-Forwarded-For hops to trust for client-IP rate limiting. `false` (no proxy), integer hop count, `true` (trust all), or a comma-separated IP/CIDR allowlist. Set it when running behind a reverse proxy or load balancer, otherwise all clients share one rate-limit bucket. A hop count is only safe when the server cannot be reached except through the proxy; if clients can connect directly, list the proxy's IP/CIDR instead. |
| `RATE_LIMIT_DISABLED`   | No       | `false`                 | Set to `true` to disable rate limiting. For testing only, never disable in production.                                                                                                                                                                                        |

**Cross-subdomain auth:**

To share auth across multiple subdomains of the same registrable domain, set `RP_ID` to the parent domain and list every subdomain origin in `RP_ORIGIN`:

```bash
RP_ID=example.com
RP_ORIGIN=https://app.example.com,https://admin.example.com,https://staging.example.com
```

A passkey registered on one subdomain works on every subdomain listed in `RP_ORIGIN`. WebAuthn requires `RP_ID` to
be either the exact hostname or a registrable suffix of every origin. The server enforces this match at verification
time.

**Session signature timing:**

Every authenticated request includes a signed timestamp. The server accepts signatures within a 60-second window to absorb normal clock skew. If your deployment has clients with persistently skewed clocks (more than a minute off), authenticated requests will fail with `session_timestamp_out_of_range`, which the SDK reports as `CLOCK_SKEW`. This window is currently a server-side constant, `SESSION_SIG_TOLERANCE_SECONDS` in `packages/server/src/constants.ts`.

**Database:**

Nymity requires Postgres 14 or later. When using Docker Compose, a Postgres container is included and migrations
run automatically on startup. To run migrations manually against an external database:

```bash
docker run --rm -e DATABASE_URL=postgres://... nymity/server:latest node dist/db/migrate.js
```

The server image is published to Docker Hub as `nymity/server`. You can also build it yourself from the repo root with `docker build -t nymity/server .`

**Database maintenance:**

The server prunes expired challenges, nonces, and old sessions itself, running the `nymity_gc()` function
in-process every `GC_INTERVAL_SECONDS` (default 3600). Only one instance sweeps at a time, coordinated by a Postgres
advisory lock, so this is safe to run with multiple replicas. No setup is required.

If you would rather drive cleanup from an external scheduler, set `GC_INTERVAL_SECONDS=0` to disable the in-process
timer and call the function on a schedule your database supports:

```sql
select cron.schedule('nymity-gc', '0 3 * * *', 'select nymity_gc()');
```

**Backups:**

Nymity stores no PII, but losing the database means every registered user loses access to their account. The mnemonic alone is not enough to recover without a server record of the root public key. Back up regularly.

A nightly `pg_dump` is the minimum:

```bash
pg_dump "$DATABASE_URL" --no-owner --no-privileges -Fc -f nymity-$(date +%F).dump
```

For production, use your platform's native point-in-time recovery (Supabase, RDS, and most managed Postgres
providers include this) and verify a restore at least once before going live. Back up at least hourly so you never lose more than an hour of new registrations, and test your restore process so you know how long it takes to come back online. Until the database is restored, users cannot log in.

---

## Security

Nymity's cryptographic design is documented in [docs/threat-model.md](./docs/threat-model.md). Key properties:

- **No passwords** - nothing to steal from the server
- **No PII stored** - a breached database reveals no real world identities
- **Phishing-resistant** - WebAuthn origin binding means passkeys only work on the registered domain
- **Replay-resistant** - all challenges are single-use, scoped, and short-lived
- **Signed requests** - session keys sign every API call; a stolen session ID alone cannot be replayed
- **Private keys never readable** - sessions survive page reloads via a non-extractable session key kept in IndexedDB; no script can export it
- **No cookies** - every request is authenticated by its signature, so there is no bearer token to steal and nothing for CSRF to ride on

---

## License

Nymity is free and open source, under two licenses:

- **The server** (`packages/server` and the `nymity/server` image) is [AGPL-3.0-only](./packages/server/LICENSE).
  You can run it, modify it and use it for any app, commercial or not. If you run a modified version for other
  people, you must share your changes under the same license.
- **`@nymity/sdk` and `@nymity/verify`** are [MIT](./LICENSE). They go inside your own app and API, and place no
  obligations on your code beyond keeping the license notice.

Using an unmodified server with your app does not make your app subject to the AGPL. Releases 0.1.0 and 0.1.1 were
published entirely under MIT.