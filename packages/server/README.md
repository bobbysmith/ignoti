# @nymity/server

Reference backend for the Nymity protocol. Stateless and PII-free. Stores only opaque public keys, opaque IDs, and 
ephemeral challenges/sessions.

## Quickstart

```bash
cp .env.example .env.local           # fill in DATABASE_URL and INTROSPECTION_SECRET
pnpm --filter @nymity/shared build   # the server imports the built shared package
pnpm db:migrate                      # apply the migrations in src/db/migrations
pnpm dev                             # http://localhost:8787/health
```

## Database

Works with any Postgres 14+. The schema is built by the numbered migrations in `src/db/migrations`.

## Endpoints

See `src/routes/auth.ts`, `src/routes/devices.ts`, `src/routes/sessions.ts`, and `src/routes/health.ts`. All bodies are JSON. Authenticated requests carry signatures 
verified server-side; no cookies, no bearer tokens.

## License

[AGPL-3.0-only](./LICENSE). See the [root README](../../README.md#license) for how the server and SDK
licenses fit together.

## Logging

We never log private keys, signatures, mnemonics, IPs, or anything that could deanonymize a user. If you add a log 
line near auth code, double-check.
