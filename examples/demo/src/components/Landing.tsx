import { Link } from 'react-router-dom';
import { Header } from './Header';

export function Landing() {
  return (
    <div className="container" style={{ paddingTop: 'var(--header-height)' }}>
      <Header />

      <section className="hero">
        <h1>nymity</h1>
        <p className="prompt">
          $ npm install <span className="accent">@nymity/sdk</span>
        </p>
        <Link to="/demo" className="button primary">
          enter the demo
        </Link>
      </section>

      <hr />

      <section>
        <h2>you own it.</h2>
        <p>
          One npm package. No WebAuthn code, no token management, no key handling. You deploy the
          server with Docker. You own the database. No third party sees your users, issues your
          tokens, or can revoke access.
        </p>
      </section>

      <hr />

      <section>
        <h2>sign in. leave nothing behind.</h2>
        <p>Three layers of identity, each with a different lifetime and threat model:</p>
        <dl>
          <dt>root key</dt>
          <dd>BIP39 mnemonic + Ed25519 - offline, recovery only</dd>
          <dd className="layer-arrow">↓</dd>
          <dt>device key</dt>
          <dd>WebAuthn passkey - registered per device</dd>
          <dd className="layer-arrow">↓</dd>
          <dt>session key</dt>
          <dd>ephemeral Ed25519 (WebCrypto) - non-extractable, signs requests</dd>
        </dl>
        <p>
          You create your identity through a generated 12-word mnemonic. From that a root keypair is
          derived that is never sent to the server whole, only the public key is registered. A
          passkey is then registered on your device. That's it. From that point on, your passkey is
          your daily auth. The mnemonic stays offline and is only needed to add a new device or
          recover access.
        </p>
        <p>
          On login, the server issues a challenge. Your passkey signs it. The server verifies, then
          the SDK generates a fresh ephemeral keypair for the session. Every subsequent request is
          signed with that ephemeral key, the private key bytes never leave the WebCrypto subsystem.
        </p>
      </section>

      <hr />

      <section>
        <h2>no email. no name. no trace.</h2>
        <table>
          <thead>
            <tr>
              <th>stored</th>
              <th>not stored</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>root public key</td>
              <td>your name</td>
            </tr>
            <tr>
              <td>WebAuthn credential ID</td>
              <td>your email</td>
            </tr>
            <tr>
              <td>session metadata (expiry, device)</td>
              <td>your phone number</td>
            </tr>
            <tr>
              <td>last used timestamps</td>
              <td>your IP address</td>
            </tr>
          </tbody>
        </table>
        <p>
          The server knows a public key exists and that someone with the matching private key has
          authenticated, but it doesn't know who that someone is.
        </p>
      </section>

      <hr />

      <section>
        <h2>how it stays that way.</h2>
        <ul>
          <li>
            <strong>Non-extractable private keys.</strong> Session keys are generated inside
            WebCrypto with <code>extractable: false</code>, so their raw bytes never enter the JS
            heap. The root key is derived from the mnemonic only when it is needed, imported the
            same way, and its bytes are wiped right after. XSS can trigger a signature but cannot
            steal the key.
          </li>
          <li>
            <strong>Per-request signed proofs.</strong> Every authenticated request carries a signed
            payload binding the HTTP method, full URL, timestamp, and a UUID nonce. The server
            rejects replays, expired timestamps, and reused nonces.
          </li>
          <li>
            <strong>No cookies.</strong> The session ID and its non-extractable key are kept in
            IndexedDB and every request is authenticated by its signature, so there is no bearer
            token to steal and no cookie for a cross-site request to ride on.
          </li>
          <li>
            <strong>Account enumeration protection.</strong> Registration answers the same whether
            or not an account exists. Recovery only says whether an account exists to someone who
            sends its root public key, which can only be derived from the mnemonic. An attacker
            cannot probe for registered users.
          </li>
          <li>
            <strong>Root JWS binding.</strong> Device registration, recovery, and revocation require
            a signed JWS from the root key. A stolen passkey alone cannot register new devices or
            revoke existing ones without the mnemonic.
          </li>
        </ul>
      </section>
    </div>
  );
}
