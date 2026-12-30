# Contributing

## Development setup

Nymity is a pnpm monorepo. Enable Corepack so the pinned pnpm version is used, then install and build the shared
package that the server, SDK and verifier import:

```bash
corepack enable
pnpm install
pnpm --filter @nymity/shared build
```

To run the server locally, follow the quickstart in [packages/server/README.md](./packages/server/README.md).

## Checks

Every pull request must pass:

```bash
pnpm lint
pnpm typecheck
pnpm build
pnpm test
```

Unit tests enforce 100% coverage. Integration tests run in CI against a disposable Postgres. To run them locally, copy
`packages/server/.env.test.example` to `packages/server/.env.test.local`, point it at a database whose name ends in
`_test`, then run:

```bash
pnpm --filter @nymity/server db:migrate:test
pnpm --filter @nymity/server test:integration
```

The integration tests truncate every table in that database.

## Security issues

Do not open an issue or pull request for a vulnerability. Report it privately as described in
[SECURITY.md](./SECURITY.md).

## Licensing

Contributions are accepted under the license of the code they change: AGPL-3.0-only for `packages/server`, and MIT for
everything else. See [LICENSE](./LICENSE).

## Developer Certificate of Origin

Every commit must be signed off, certifying that you wrote the change or otherwise have the right to submit it under
the project's licenses, as described in the [Developer Certificate of Origin 1.1](https://developercertificate.org).
Sign off by committing with `-s`:

```bash
git commit -s -m "Describe the change"
```

This adds a line with your name and email to the commit message:

```
Signed-off-by: Your Name <you@example.com>
```

The name may be a pseudonym you consistently use.
