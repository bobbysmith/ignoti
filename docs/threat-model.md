# Nymity Threat Model

This document defines what Nymity protects against, what it explicitly does **not** protect against, and the assumptions the design relies on. Anyone evaluating, integrating, or auditing Nymity should read this first.

> Status: living document. Updates require a PR with reviewer sign-off.

## 1. System overview

Nymity is a free, open-source, self-hosted authentication platform - a privacy-first alternative to Sign in with Google/Apple. Builders deploy a pre-built backend server they own and control, and integrate the client SDK into their app. Their users get passkey-based auth without surrendering their identity to any third party.

Nymity uses a self-sovereign identity protocol with three layers:

- **Root identity** - Ed25519 keypair derived from a 12-word BIP39 mnemonic. Used only for account recovery and 
  high-stakes operations, ex. revoking devices. Never stored.
- **Device identity** - A WebAuthn passkey bound to the user agent's authenticator (TPM, Secure Enclave, hardware 
  key). Used for daily login.
- **Session identity** - Ephemeral, non-extractable Ed25519 keypair generated in the browser at login. Signs all subsequent API requests 
  until expiry.

The backend stores only opaque public keys, opaque IDs (UUIDs), single-use challenges, and session metadata. It 
never sees the mnemonic, root private key, passkey private key, session private key, IP-to-identity mapping, 
or device fingerprint - and collects no PII (no email, phone number, or real-world identifier) by design.

## 2. Assets we are protecting

`userId` is a random UUID generated server-side at registration - it is not the public key. Using the public
key as the identifier would allow any observer with the `userId` to trivially confirm which public key it
corresponds to, collapsing the pseudonymity layer. The UUID breaks that link: the root public key is stored
in the DB but is never echoed back to clients or included in tokens.

| Asset                     | Where it lives                          | Confidentiality           | Integrity | Availability                |
|---------------------------|-----------------------------------------|---------------------------|-----------|-----------------------------|
| Mnemonic phrase           | User's head / paper / password manager  | Critical                  | Critical  | High (loss = account loss)  |
| Root private key          | Derived in memory only, wiped after use | Critical                  | Critical  | N/A (re-derivable)          |
| Passkey private key       | Authenticator's secure enclave          | Critical (hardware-bound) | Critical  | Medium (per-device)         |
| Session private key       | Non-extractable, in browser IndexedDB   | High                      | High      | Low (re-creatable on login) |
| User pseudonym (`userId`) | Backend DB only                         | Medium                    | High      | High                        |
| Device list               | Backend DB                              | Medium                    | High      | High                        |

## 3. Attacker model

We consider the following attacker capabilities:

- **A1 - Network attacker.** Can observe and modify traffic between the client and the Nymity server. Cannot break TLS.
- **A2 - Server compromise.** Can read the entire database and tamper with server code. Cannot retroactively 
  compromise material the server never possessed (mnemonics, private keys).
- **A3 - Phishing site.** Can host a convincing UI on a different origin and trick the user into visiting it.
- **A4 - Browser extension / supply chain.** Has script-level access to the Nymity origin's page (XSS, malicious 
  extension, compromised dependency).
- **A5 - Device thief.** Has physical possession of an unlocked device.
- **A6 - Mnemonic theft.** Has obtained the user's 12-word mnemonic.
- **A7 - Mass surveillance.** Operates at backbone scale, correlates traffic, and subpoenas providers.

## 4. What Nymity protects against

### Phishing (A1, A3)
WebAuthn binds the credential to the **origin** at registration. A passkey created for `app.example` cannot be used 
to authenticate against `app-example.evil`. The authenticator refuses, and no signature is produced. **Mitigation: 
WebAuthn origin binding.**

### Password reuse and credential stuffing
There are no passwords. **Mitigation: by design.**

### Server-side credential theft (A2)
The server never receives, stores, or transmits private keys or mnemonics. A full DB dump yields public keys and 
pseudonymous UUIDs; nothing that can be replayed against another service or used to impersonate the user. 
**Mitigation: zero-knowledge backend.**

### Session hijacking (A1, A2)
Sessions are bound to an ephemeral public key registered at login. Every authorized request is signed with the 
corresponding private key, which never leaves the client. A stolen session ID alone cannot be replayed - the 
attacker would also need the session private key.

Session persistence across page reloads comes from the key alone. The SDK keeps the session ID next to the session 
keypair in IndexedDB, with the private key non-extractable: script can sign with it but cannot read it, and it is 
never written to localStorage. On reload, the SDK makes one signed request (`GET /api/sessions/current`) to confirm 
the session is still live. There is no cookie and no other bearer secret: the session ID is not secret, and the 
server only acts on requests signed by the key the session was created with. A session never changes its key, and 
no endpoint can attach a different key to it.

This is the model SSH keys, passkeys, and DPoP-bound OAuth tokens (RFC 9449) use: the device holds a private key the 
server never sees, every request proves possession, and revoking access means the server stops accepting that key. A 
stolen session ID is useless, and there is no token whose theft could be detected after the fact because there is no 
token to steal. What remains is an attacker with live XSS on the page, who can sign from inside that page while 
their script runs. That is game-over for any browser session regardless of storage mechanism; the non-extractable key 
stops them from carrying the session to another machine.

The Nymity server sets no cookies and the SDK sends requests with `credentials: 'omit'`, so there are no ambient 
credentials for a cross-site request to ride on. CSRF protection comes from the per-request signature: a forged 
request without a valid signature is rejected. Because no cookie is involved, the server can run on any domain, 
several `RP_ORIGIN` entries do not share any session state (each origin has its own IndexedDB), and separate tabs 
restore independently without racing. **Mitigation: signed-request sessions with non-extractable keys, persisted 
per origin in IndexedDB; no bearer tokens.**

### Replay attacks (A1)
Every challenge is single-use, scoped to a purpose (`register`, `login`, `recover`, `session`), and expires within 
`CHALLENGE_TTL_SECONDS`. Reusing a captured challenge is rejected. **Mitigation: nonce-style challenges with short 
TTL and consumed-at marker.**

### Backend identity correlation (A2, A7)
Nymity stores no email, phone, social account, or any third-party identifier. User IDs are random UUIDs. The 
protocol carries no PII (personally identifiable information). A breached or subpoenaed database cannot link `userId` 
to a real-world identity without out-of-band data. **Mitigation: PII-free schema.**

### Device loss (A5, partial)
A lost device retains its passkey, but: (a) the authenticator requires user verification (biometric/PIN) before 
signing, and (b) the rightful owner can recover via mnemonic on a new device and revoke the lost device. 
**Mitigation: WebAuthn user verification, mnemonic recovery, and revocation.**

## 5. What Nymity does NOT protect against

These are explicit non-goals. Documenting them is a feature, not a regression.

### Mnemonic theft (A6)
Anyone with the 12-word mnemonic **is** the user, by definition. We deliberately have no recovery path beyond the 
mnemonic, adding one would reintroduce a centralized authority. Users must store the mnemonic offline and treat it 
like a private key.

### Active XSS on the integrating site (A4)
If an attacker injects script into a page that hosts the Nymity SDK, they can use the session key from that page 
while their script is running and forge requests as the user. They cannot export the session key, and they cannot 
bind a key of their own to the session, so the session cannot be continued from another machine. **They cannot 
exfiltrate the passkey private key or the mnemonic.** Mitigations are the integrator's responsibility: strict content security policy, 
dependency review, Subresource Integrity, no `dangerouslySetInnerHTML` near auth surfaces.

### Compromised authenticator firmware (A5, advanced)
If the device's secure enclave is broken, ex. an unpatched hardware vulnerability, the passkey can be extracted. 
Out of scope, we trust the WebAuthn substrate.

### Coercion ("$5 wrench attack")
A user forced to authenticate is indistinguishable from a willing one. Consider duress mnemonics in a future major 
version.

### Account enumeration
`register` returns an identical response whether or not the root public key was seen before (it upserts and echoes
the same shape either way), so it never signals prior existence.

`recover` deliberately does not hide existence from the caller: an unknown root public key returns `404
user_not_found` rather than an equalized success. This is a considered trade-off. Preventing enumeration here would
require returning success for a non-existent account, which forces the SDK to prompt for a passkey it cannot use and
mints an orphan credential in the authenticator on every wrong recovery phrase - a compounding UX and security
problem (orphan credentials then surface in the login picker and fail later logins). The enumeration exposure is
narrow: the root public key is derivable only from the mnemonic and is never exposed by the server, so the positive
response is reachable only by someone who can already prove ownership of the account. An attacker without the
mnemonic cannot produce a registered root public key and learns nothing. The positive response also lists the
account's active credential IDs as `excludeCredentials`, so an authenticator that already holds one of its passkeys
refuses to create a duplicate or overwrite it. `RECOVER` remains rate limited
(`routes/auth.ts`).

### Denial of service
Standard mitigations only, rate limiting, infra-level WAF. Not a cryptographic guarantee.

### Cross-device account linkage
A user who reuses the same WebAuthn `userHandle` across origins could in principle be correlated by colluding RPs.
We use a per-account opaque UUID, but downstream integrators must not echo it back across other auth surfaces.

## 6. Cryptographic primitives

| Use                   | Primitive                                                         | Library                              |
|-----------------------|-------------------------------------------------------------------|--------------------------------------|
| Mnemonic              | BIP39 (12 words / 128-bit entropy)                                | `@scure/bip39`                       |
| Root key derivation   | BLAKE2b KDF on BIP39 seed                                         | `@noble/hashes`                      |
| Root signatures       | Ed25519                                                           | `@noble/curves` (public key) + WebCrypto (signing) |
| Session key           | Ed25519, non-extractable                                         | WebCrypto (`crypto.subtle`)          |
| Device authentication | WebAuthn (EdDSA / ES256 / RS256)                                  | Browser and `@simplewebauthn/server` |
| Attestation hash      | SHA-256 of the attestation, signed by the root key                | WebCrypto (`crypto.subtle`)          |
| Random                | `crypto.getRandomValues` (client) / `crypto.randomBytes` (server) | Native                               |

We do not roll our own crypto. Any change to this table requires explicit security review.

## 7. Security boundaries (what each party trusts)

- **The user** trusts: their authenticator, their browser, the integrating site's origin, and transitively the 
  Nymity SDK shipped to that origin.
- **The integrator** trusts: the SDK source they audit, the Nymity server they self-host, the user's 
  authenticator.
- **The Nymity server** trusts: nothing about the client. Every request is verified by signature. The server treats 
  client input as adversarial.

## 8. Operational requirements (for self-hosters)

These are not optional. A deployment that violates them is not implementing the threat model above.

1. **TLS everywhere.** WebAuthn refuses non-HTTPS origins outside `localhost`, and the SDK refuses a non-HTTPS 
   `backendUrl` outside `localhost`. The server must enforce HTTPS at the infrastructure level too.
2. **No PII in logs.** The server's request logger is configured to omit the client IP (custom `req` serializer), so the default logs carry method and path but no address. Keep it that way: never log signatures, public keys, IPs joined to user IDs, or request bodies near auth code. Note a reverse proxy in front of the server may keep its own IP access logs, so configure that layer accordingly.
3. **Tight CORS.** Only the origins listed in `RP_ORIGIN` are allowed (it is a comma-separated list; every entry must be a subdomain of `RP_ID`).
4. **Constant-time comparisons** for any signature/public-key check.
5. **Challenge GC.** Expired challenges must be deleted, not just marked consumed.
6. **No silent migrations.** Schema changes that could leak data require a documented migration path.
7. **No bearer credentials.** Do not add cookies or tokens that authenticate on their own. Every session-authenticated 
   route must verify the per-request signature.

## 9. Open questions / future work

- **Duress mnemonic** - a second mnemonic that authenticates but flags the session.
- **Multi-recipient recovery (Shamir's Secret Sharing)** - for users who can't reliably store one mnemonic.
- **Per-RP user handles** - to harden against cross-site correlation by colluding integrators.
- **Hardware attestation policy** - currently `attestation: 'none'`. Stricter policies for high-stakes deployments.
- **Anonymity set analysis** - at what user count does pseudonymity become practically anonymous?
- **Request body signing** - session request signatures cover the method and full URL but not the body. For 
  high-value writes (payments, admin actions), bind a body digest into the signature and require it on any request 
  that carries a body.

## 10. Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md).
