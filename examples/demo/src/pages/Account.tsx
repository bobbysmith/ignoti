import { useEffect, useRef, useState } from 'react';
import { Header } from '../components/Header';
import { useSession } from '../context/session';
import { nymity } from '../nymity';

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

function formatDate(value: string | number): string {
  return dateFormat.format(new Date(value));
}

export function Account() {
  const { session } = useSession();
  const [devices, setDevices] = useState<Awaited<ReturnType<typeof nymity.getDevices>> | null>(
    null
  );
  const [sessions, setSessions] = useState<Awaited<ReturnType<typeof nymity.getSessions>> | null>(
    null
  );
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<{
    deviceId: string;
    credentialId: string;
  } | null>(null);
  const [deviceError, setDeviceError] = useState<string | null>(null);
  const mnemonicRef = useRef<HTMLInputElement>(null);
  const [signedHeaders, setSignedHeaders] = useState<Record<string, string> | null>(null);
  const [apiResponse, setApiResponse] = useState<Record<string, unknown> | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);

  useEffect(() => {
    nymity
      .getDevices()
      .then(setDevices)
      .catch(() => {});
    nymity
      .getSessions()
      .then(setSessions)
      .catch(() => {});
  }, []);

  if (!session) {
    return null;
  }

  async function handleRevokeSession(sessionId: string) {
    const currentSession = session;
    if (!currentSession) return;
    setSessionError(null);
    try {
      await nymity.revokeSession(sessionId);
      if (sessionId === currentSession.sessionId) {
        return;
      }
      nymity
        .getSessions()
        .then(setSessions)
        .catch(() => {});
    } catch (e) {
      setSessionError((e as Error).message);
    }
  }

  async function handleRevokeDevice() {
    if (!revokeTarget) return;
    const mnemonic = mnemonicRef.current?.value ?? '';
    setDeviceError(null);
    try {
      await nymity.revokeDevice(
        revokeTarget.deviceId,
        mnemonic,
        session?.userId ?? '',
        revokeTarget.credentialId
      );
      setRevokeTarget(null);
      nymity
        .getDevices()
        .then(setDevices)
        .catch(() => {});
    } catch (e) {
      setDeviceError((e as Error).message);
    }
  }

  async function handleLogout() {
    setLoggingOut(true);
    setLogoutError(null);
    try {
      await nymity.logout();
    } catch (e) {
      setLogoutError((e as Error).message);
    } finally {
      setLoggingOut(false);
    }
  }

  async function handleSignRequest() {
    setApiResponse(null);
    setApiError(null);

    const backendUrl = import.meta.env.VITE_BACKEND_URL ?? 'http://localhost:8787';
    const url = `${backendUrl}/api/sessions`;

    let headers: Record<string, string>;
    try {
      headers = await nymity.getSessionHeaders('GET', url);
      setSignedHeaders(headers);
    } catch {
      setSignedHeaders(null);
      return;
    }

    try {
      const res = await fetch(url, { headers });
      const body = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        setApiError(`rejected: ${String(body.error ?? res.status)}`);
        return;
      }
      setApiResponse(body);
    } catch {
      setApiError('could not reach the backend');
    }
  }

  return (
    <>
      <Header slug="demo" />

      <main className="app-main">
        <div
          className="dashboard-section"
          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}
        >
          <button
            type="button"
            className="link-btn"
            onClick={handleLogout}
            disabled={loggingOut}
            style={{ marginLeft: 'auto' }}
          >
            {loggingOut ? 'leaving...' : logoutError ? '→ retry leave' : '→ leave'}
          </button>
        </div>
        {logoutError && (
          <p style={{ color: 'var(--error-color)' }}>logout did not complete: {logoutError}</p>
        )}
        <div className="dashboard-section">
          <h2>session</h2>
          <table>
            <tbody>
              <tr>
                <td>user</td>
                <td>{session.userId}</td>
              </tr>
              <tr>
                <td>session</td>
                <td>{session.sessionId}</td>
              </tr>
              <tr>
                <td>device</td>
                <td>{session.deviceId}</td>
              </tr>
              <tr>
                <td>expires</td>
                <td>{formatDate(session.expiresAt)}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="dashboard-section">
          <h2>session signing</h2>
          <p>
            Call <code>getSessionHeaders</code> to sign an authenticated request, then send it to
            the backend. The server verifies the session signature and responds.
          </p>
          <button type="button" className="primary" onClick={handleSignRequest}>
            sign &amp; call GET /api/sessions
          </button>
          {signedHeaders && (
            <pre style={{ marginTop: '1rem', overflowX: 'auto' }}>
              {JSON.stringify(signedHeaders, null, 2)}
            </pre>
          )}
          {apiError && <p style={{ color: 'var(--error-color)' }}>{apiError}</p>}
          {apiResponse && (
            <>
              <p style={{ marginBottom: 0 }}>response from the backend:</p>
              <pre style={{ marginTop: '0.5rem', overflowX: 'auto' }}>
                {JSON.stringify(apiResponse, null, 2)}
              </pre>
            </>
          )}
        </div>

        <div className="dashboard-section">
          <h2>devices</h2>
          {deviceError && <p style={{ color: 'var(--error-color)' }}>error: {deviceError}</p>}
          {devices === null ? (
            <p>loading...</p>
          ) : devices.length === 0 ? (
            <p>none</p>
          ) : (
            <ul className="item-list">
              {devices.map(d => (
                <li key={d.id}>
                  <div className="item-head">
                    <span className="item-title">{d.deviceName ?? 'unnamed'}</span>
                    <button
                      type="button"
                      onClick={() =>
                        setRevokeTarget(
                          revokeTarget?.deviceId === d.id
                            ? null
                            : { deviceId: d.id, credentialId: d.credentialId }
                        )
                      }
                    >
                      {revokeTarget?.deviceId === d.id ? 'cancel' : 'revoke'}
                    </button>
                  </div>
                  <div className="item-meta">
                    <span>registered {formatDate(d.createdAt)}</span>
                    <span>last used {d.lastUsedAt ? formatDate(d.lastUsedAt) : 'never'}</span>
                  </div>
                  {revokeTarget?.deviceId === d.id && (
                    <div className="item-confirm">
                      <input ref={mnemonicRef} placeholder="enter recovery phrase to confirm" />
                      <button type="button" onClick={handleRevokeDevice}>
                        confirm revoke
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="dashboard-section">
          <h2>sessions</h2>
          {sessionError && <p style={{ color: 'var(--error-color)' }}>error: {sessionError}</p>}
          {sessions === null ? (
            <p>loading...</p>
          ) : sessions.length === 0 ? (
            <p>none</p>
          ) : (
            <ul className="item-list">
              {sessions.map(s => (
                <li key={s.id}>
                  <div className="item-head">
                    <code className="item-title">{s.id}</code>
                    <button type="button" onClick={() => handleRevokeSession(s.id)}>
                      revoke
                    </button>
                  </div>
                  <div className="item-meta">
                    {s.isCurrent && <span className="item-tag">this session</span>}
                    <span>created {formatDate(s.createdAt)}</span>
                    <span>expires {formatDate(s.expiresAt)}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </main>
    </>
  );
}
