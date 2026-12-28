# @ignoti/verify

Server-side session verification for [Ignoti](https://github.com/bobbysmith/ignoti). Validates the signed
session headers produced by the client SDK's `getSessionHeaders()` against your self-hosted Ignoti server.

Zero runtime dependencies. Node 24+.

## Usage

```ts
import { IgnotiVerifier } from '@ignoti/verify';

const verifier = new IgnotiVerifier({
  serverUrl: 'https://your-ignoti-server.example.com',
  publicUrl: 'https://api.example.com', // this backend, as the browser addresses it
  introspectionSecret: process.env.INTROSPECTION_SECRET, // the Ignoti server's INTROSPECTION_SECRET
});
```

**Express**

```ts
app.use('/api', verifier.expressMiddleware());

app.get('/api/feed', (req, res) => {
  // req.ignoti = { sessionId, userId, deviceId, expiresAt }
  res.json({ feed: loadFeedFor(req.ignoti.userId) });
});
```

**Fastify**

```ts
app.get('/feed', { preHandler: [verifier.fastifyPreHandler()] }, async req => {
  return { feed: await loadFeedFor(req.ignoti.userId) };
});
```

**Any framework**

```ts
const result = await verifier.verify({
  method: req.method,
  url: req.originalUrl, // path and query string, starting with '/'
  headers: req.headers,
});

if (result.valid) {
  // result.userId, result.deviceId, result.sessionId, result.expiresAt
} else {
  // result.error - e.g. 'session_not_found', 'session_expired', 'session_nonce_used'
}
```

## How it works

Each call forwards the four session headers plus the method and full URL to your Ignoti server's
`POST /api/sessions/verify` endpoint (RFC 7662-style introspection). The server runs the full check -
Ed25519 signature, session revocation and expiry, timestamp window, and single-use nonce - and returns the
authenticated identity. Verification is centralized by design: instant revocation and replay prevention
require the Ignoti server's state, so sessions cannot be verified offline.

The endpoint only answers callers that present the server's `INTROSPECTION_SECRET`. A wrong or missing secret
makes `verify()` throw `IgnotiVerifyError` with `httpStatus` 401.

The signature covers the method and the full request URL: host, path, and query string. Headers signed for
another backend, another path, or another query are rejected. The host comes from `publicUrl`, never from the
`Host` header, which the sender controls. The request body is not covered by the signature.

`url` must be the path and query string, starting with `/`. `verify()` throws a `TypeError` for a full URL,
because a full URL usually comes from the request line or the `Host` header, which the sender controls. The
middlewares answer such a request with 401. With a Web-standard `Request`:

```ts
const { pathname, search } = new URL(request.url);
await verifier.verify({
  method: request.method,
  url: pathname + search,
  headers: Object.fromEntries(request.headers),
});
```

Rules:

- **Verify each request exactly once.** The nonce is consumed on verification; verifying the same headers
  twice returns `session_nonce_used`.
- **Never cache a `valid: true` result across requests.** Every request carries a fresh signature.

`verify()` throws `IgnotiVerifyError` when introspection itself fails - server unreachable, timeout, or a
malformed response - and `TypeError` when `url` is not a path. An invalid session is a *successful* introspection and comes back as
`{ valid: false, error }`.

## Options

| Option      | Default | Description                                             |
|-------------|---------|---------------------------------------------------------|
| `serverUrl` | -       | Base URL of your self-hosted Ignoti server. Required. Must be `https`, except for `localhost`, `127.0.0.1` and `[::1]`. Redirects are not followed. |
| `publicUrl` | -       | Public base URL of your backend. Required.              |
| `introspectionSecret` | - | The Ignoti server's `INTROSPECTION_SECRET`, sent as a bearer token. Required. Keep it out of client code. |
| `allowInsecureHttp` | `false` | Allow an `http` `serverUrl` on a non-loopback host. The introspection secret and session identities then travel unencrypted, so only use it on a private network you trust. |
| `timeoutMs` | `5000`  | Abort the verification request after this many ms.      |
| `fetch`     | global  | Custom fetch implementation (tests, edge runtimes).     |

## License

MIT
