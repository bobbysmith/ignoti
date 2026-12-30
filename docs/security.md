# How Nymity protects your users

This covers the attacks that matter most for an auth system and how Nymity handles each one. It is written for 
builders evaluating whether Nymity is the right fit, not for cryptographers. The full technical details are in the 
threat model.

---

## No passwords means no password problems

Nymity has no passwords. There is nothing to phish, nothing to reuse across sites, and nothing for an attacker to 
brute-force or find in a breach dump. Authentication is always done with a passkey, a hardware-bound cryptographic 
key that never leaves the user's device.

## Phishing does not work

Passkeys are bound to the exact origin they were created on. A passkey registered at `app.example.com` cannot be 
used to authenticate at `fake-app.example.com` or any other domain. The authenticator will simply refuse to produce 
a signature. Users cannot be tricked into handing over credentials to a lookalike site, even a convincing one.

This also covers adversarial proxies that sit between the user and your site and replay requests in real time. The 
WebAuthn signature is tied to the origin, not just the URL the user sees.

## The server learns almost nothing

When a user registers, the server stores:

- A random UUID for their account
- Their device's passkey public key
- Their root identity public key (derived from their mnemonic)

That is it. No email, no phone number, no IP-to-identity mapping. If your database is breached, the attacker gets a 
list of public keys and UUIDs. There is no password to crack and no PII to sell.

## Server compromise does not mean account takeover

A server compromise is serious, but Nymity limits what an attacker can do with it.

What they get:

- Public keys (useless without the corresponding private keys)
- Pseudonymous UUIDs (not linked to any real-world identity)
- Session metadata (which device was last used, when)
- Active session records (but sessions are signed, so they cannot be forged without the private key)

What they do not get: mnemonics, root private keys, passkey private keys, session private keys. None of those ever 
reach the server. An attacker who owns your database cannot impersonate your users.

## You are not downstream of anyone else's breach

OAuth and OIDC providers ("Sign in with Google", Auth0, Clerk) are central points of failure. If Google's auth 
infrastructure is compromised, every application using it is affected, whether that application was targeted or not.
Nymity is self-hosted. Your auth is only as compromised as your own server.

## Session hijacking is much harder than it sounds

After login, sessions are bound to an ephemeral keypair generated in the browser. Every subsequent API request is 
signed with the session private key, which is never sent to any server and never placed in localStorage. A stolen 
session ID alone is useless because the attacker does not have the key needed to produce valid request signatures, 
and no endpoint lets anyone attach a different key to an existing session.

There is no bearer token at all. The session ID is not a secret; it only names the session. Proof comes from the 
signature on each request, so there is nothing in a cookie or header that a thief could copy and replay.

## Tokens are never in localStorage

Many auth systems store session tokens or JWTs in `localStorage`. Any script running on your page can read 
`localStorage`, including third-party analytics, chat widgets, and injected ads. Nymity has no token to store. The 
session signing key is held as a non-extractable key in IndexedDB: scripts can ask the browser to sign with it, but 
cannot read it.

## CSRF is blocked by design

Every authenticated request must include a live Ed25519 signature produced by the session private key, which is 
only usable by pages on your origin. A malicious page on a different origin cannot reach that key and cannot produce 
a valid signature. A forged request without a valid signature is rejected by the server.

Nymity sets no cookies and the SDK sends requests with `credentials: 'omit'`, so the browser never attaches ambient 
credentials for a cross-site request to ride on. This also means the Nymity server can live on any domain: there is 
no third-party cookie for a browser to block.

## Replay attacks are blocked

Every login and recovery flow goes through a single-use challenge. If someone captures a login request mid-flight 
and tries to replay it, the server rejects it because the challenge was already consumed. Challenges also expire 
after a short window, so a captured one is useless even if it was never used.

## Cross-endpoint replay is blocked

Each challenge is scoped to a specific purpose. A challenge issued for login cannot be used for account recovery. A 
challenge for recovery cannot be used to register a new device. A root-key signature for device registration cannot 
be used to revoke a device.

This is enforced at the protocol level, not just by convention. The `purpose` field is embedded in the signed 
payload and verified by the server on every request. An attacker who captures a valid signature from one flow 
cannot repurpose it for another.

Root-key signatures also name the server they are for: the SDK signs its `backendUrl` as the `aud` claim, and the 
server rejects any `aud` other than its `PUBLIC_URL`. A user who reuses one recovery phrase on two Nymity deployments 
cannot have a signature made for one accepted by the other.

## The root key approves one specific passkey

When a device is registered or recovered, the root-key signature covers a SHA-256 hash of the passkey attestation 
being submitted, and the server checks that the attested credential is the one named in the signature. A request 
modified in transit to carry a different passkey public key fails signature verification.

## Recovery cannot overwrite an existing passkey

When a user recovers on a device, the server tells the authenticator which passkeys the account already has. An 
authenticator or password manager that holds one of them refuses to register another, so recovery never silently 
replaces a working passkey or leaves a device record that nothing can sign in with. The user is told to sign in 
with the passkey they already have.

## Account enumeration is blocked

`/register` returns an identical response whether or not the mnemonic was seen before, so it never reveals prior 
existence. `/recover` does tell the caller whether an account exists - but only a caller who already submitted that 
account's root public key, which is derivable only from the 12-word mnemonic and is never exposed by the server. In 
other words, the only way to learn that an account exists is to prove you are its owner. An attacker who does not 
hold the mnemonic cannot produce a registered root public key (guessing a 32-byte Ed25519 key is infeasible), so 
they cannot enumerate accounts. `/recover` returns a distinct "no account" response by design: it lets the SDK 
reject a wrong recovery phrase before prompting for a passkey, rather than minting an orphan credential in the 
authenticator on every mistyped phrase.

## There is no support team to social-engineer

Many high-profile account takeovers do not involve breaking crypto at all. The attacker calls support, claims to be 
the user, and gets the account reset. Nymity has no support-line recovery path. There is no "I forgot my mnemonic, 
help me reset my account" flow and no team that can override authentication. The mnemonic is the recovery mechanism 
and there is no fallback to social engineering.

## Capturing the auth flow gets you nothing

WebAuthn assertions are one-time signatures over a server-issued challenge. Even if TLS were broken and an attacker 
captured the entire registration or login exchange, they cannot replay it. The assertion contains the challenge, 
which the server marks as consumed immediately, and is cryptographically tied to the origin.

## There is no "guess the token" surface

Many auth systems use random strings as bearer tokens. If you can guess or enumerate one, you are in. Nymity 
sessions do not work this way. Every authenticated request must be accompanied by a live Ed25519 signature produced 
by the session private key. There is no token to guess because a token alone is not enough to authenticate.

## The session private key cannot be exfiltrated

The session keypair is generated with the Web Crypto API using `extractable: false`, and a session keeps that one 
key for its whole life. If an attacker gets script execution on your page while a user is logged in, they can use 
the key to make authenticated requests from that page. They cannot, however, export the raw key bytes, serialize 
the key, or send it to another server.

They also cannot swap in a key of their own. A session's key is fixed when the session is created, and no endpoint 
changes it. Resuming a session after a reload is just a signed request with that same key. Starting a new session 
requires a passkey prompt the user must approve. So the session cannot be moved off the device: the 
damage is bounded to what the script can do from the user's own browser while it is running there.

The key is stored in the browser's IndexedDB so it survives a page reload. It is deleted on logout and when its 
session is revoked. It stays non-extractable in storage, but it lives in the browser profile on disk, so it is not 
protected from malware that controls the device itself.

## Biometric or PIN is always required

Nymity sets `userVerification: required` on every authentication and registration request. The authenticator must 
verify the user, not just their presence. Tapping a security key without a PIN or presenting a device without a 
biometric will be rejected. Someone who picks up an unlocked device cannot log in without the owner's fingerprint 
or face.

## Cloned authenticators are detectable

WebAuthn tracks a sign count: a number the authenticator increments every time it signs. Nymity's server stores 
this count and rejects any login where the new count is not higher than the stored one, which is a strong signal 
that the credential was cloned. Cloning a hardware authenticator is difficult, but if it happens, the server can 
detect it and refuse the login.

This protection applies to authenticators that actually increment the counter. Many platform authenticators (Face 
ID, Touch ID, Windows Hello) always return zero, which the spec permits, and those credentials do not benefit from 
clone detection. For those devices the protection comes from the secure enclave itself rather than the counter.

## Challenge cross-user replay is blocked for recovery and registration

Recover and register challenges are scoped to a specific user. An attacker cannot take a valid challenge issued to 
their own account and use it to complete a recovery or registration flow for a different account. Login challenges 
are not user-scoped (the user is unknown at challenge issuance), but the WebAuthn assertion that consumes them 
carries the credential ID, which maps to exactly one device and one user on the server.

## Captured root-key and session signatures expire

Root-key signatures (used for device registration, recovery, and revocation) and session binding signatures both 
include an expiry time enforced by the server. Even if an attacker captures a valid signature in transit, it is 
only usable for a short window. A signature from last week cannot be replayed today.

## Revoking a device kills all its sessions atomically

When a device is revoked, the server marks both the device and all its active sessions revoked in a single database 
transaction (the rows are hard-deleted later by garbage collection, seven days on). There is no window between the 
two operations where the device is revoked but its sessions are still live. An attacker cannot race to use an active 
session after revocation has been issued. Every signed request also checks the device itself, so a session created while a revocation was in flight is rejected as well.

## Sensitive endpoints are rate limited

Registration, login, recovery, and session-creation endpoints are rate limited. An attacker cannot make unlimited 
attempts to probe the system, enumerate accounts, or brute-force challenges.

Counters are kept in each server process's memory. They reset when the process restarts, and every instance counts 
on its own, so three instances allow three times the documented budget. If you run more than one instance, add a 
shared limit in front of them (your load balancer, reverse proxy, or WAF).

The one deliberate exception is `POST /api/sessions/verify`, the introspection endpoint your backend calls to 
validate signed session headers. It is not rate limited, because it sits on your backend's hot path (one call per 
authenticated request). Instead it requires a shared secret (`INTROSPECTION_SECRET`) as a bearer token, compared in 
constant time, and rejects every other caller before doing any work.

## What Nymity cannot protect against

**Malicious JavaScript on your own page.** If an attacker injects script into your site, they can use the session 
key while their script is running in the user's browser and make API calls as that user. `extractable: false` 
prevents the key from being copied to another machine, but it does not stop an attacker who already has code execution on your origin from making calls from that page.

The defense is preventing XSS in the first place. At minimum:

- **Strict Content Security Policy.** Disallow `unsafe-inline` and `unsafe-eval`. Restrict `script-src` to your own 
  origin and any vetted third parties. Example header:
  ```
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 
  'self'; frame-ancestors 'none'
  ```
- **Subresource Integrity** on any third-party script you load via `<script src>`. If the script changes, the 
  browser refuses to execute it.
- **Avoid `dangerouslySetInnerHTML` and equivalents.** Never interpolate user-supplied data into the DOM as HTML.
- **Regular dependency audits.** Most XSS in modern apps comes from a compromised npm dependency, not your own code.
  Run `npm audit` and pin versions in CI.

**Mnemonic theft.** Anyone with the user's 12-word phrase can recover the account. Users need to store it offline 
and treat it like a private key. There is no "forgot mnemonic" flow, by design.

**Physical coercion.** If someone forces a user to authenticate, Nymity cannot stop them. Duress mnemonics (a 
second phrase that authenticates but flags the session as coerced) are on the roadmap but not yet implemented.

**A compromised authenticator.** Nymity trusts the WebAuthn layer. A device with a broken secure enclave is out of 
scope.

---

For the full technical threat model including cryptographic primitive choices, trust boundaries, and operational 
requirements for self-hosters, see the threat model.
