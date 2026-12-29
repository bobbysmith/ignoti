# Releasing

One version tag releases everything: the `nymity/server` Docker image and the `@nymity/sdk` and `@nymity/verify` npm
packages, all at the same version.

## Cutting a release

1. Set `version` in `packages/sdk/package.json` and `packages/verify/package.json` to the new version, and merge that
   to `main`.
2. Tag the merge commit on `main` and push the tag:
   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```
3. The `Release` workflow runs CI, then checks that the tag is on `main` and matches both package versions. It then
   pushes the Docker image and stages both npm packages.
4. Approve each staged package on npmjs.com, under the package's **Staged Packages** tab, or with
   `npm stage approve <stage-id>`. Approval needs 2FA. Until then, nothing new is public on npm.

A tag with a pre-release suffix, such as `v0.2.0-rc.1`, does not move the Docker `latest` tag, and its npm packages
get the `next` dist-tag instead of `latest`.

Only repository admins can create `v*` tags, and the `release tags` ruleset stops a pushed tag from being moved or
deleted.

## The release environment

Both publish jobs run in the `release` GitHub environment, which only accepts deployments from `v*` tags. The Docker Hub
credentials live in that environment, so no other workflow or branch can read them:

- `DOCKERHUB_USERNAME` (environment variable): `nymity`
- `DOCKERHUB_TOKEN` (environment secret): a Docker Hub personal access token for the `nymity` account with Read & Write
  scope

npm needs no secret. The npm job authenticates with npm trusted publishing (OIDC), and npm attaches provenance to each
package.

## Trusted publisher settings

Each package on npmjs.com has a trusted publisher with these settings:

| Field | Value |
|---|---|
| Organization or user | `nymity` |
| Repository | `nymity` |
| Workflow filename | `release.yml` |
| Environment name | `release` |
| Allowed actions | `npm stage publish` only |

In each package's settings, also turn on **Require two-factor authentication and disallow tokens**.

Renaming `release.yml`, the `release` environment or the repository breaks publishing until the trusted publisher
settings are recreated to match.
