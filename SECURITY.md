# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a
vulnerability**. Do not open a public issue, pull request, or discussion for a security problem.

Please include:

- the affected package (`@ignoti/sdk`, `@ignoti/verify`, or the server) and version or commit
- what an attacker can do, and what they need first (an account, a session, network position)
- steps or a test case that reproduce it against a local deployment

Test only against a deployment you run yourself. Do not test against other people's deployments or accounts.

## Supported versions

Ignoti is pre-1.0. Fixes land on `main` and in the next release; older releases are not patched.

## Scope

In scope: the server, the SDK, the verifier, and the deployment files in this repository (`Dockerfile`,
`docker-compose.yml`, `render.yaml`, `railway.toml`, `fly.toml`, and the GitHub workflows).

Out of scope: the demo app in `examples/`, and the limits [docs/security.md](./docs/security.md) and
[docs/threat-model.md](./docs/threat-model.md) already describe, such as script injected into an integrator's own
page using the session while that page is open.
