import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSessionKeyStore, type StoredSession } from '@/core/session-key-store.ts';

const SCOPE = 'https://auth.example.com';

type Failure = 'open' | 'get' | 'put' | 'delete' | 'abort';

/**
 * Minimal in-memory IndexedDB: one database, one object store, and the
 * request/transaction events the key store relies on.
 */
function installFakeIndexedDB() {
  const records = new Map<string, unknown>();
  const state = {
    records,
    failures: new Set<Failure>(),
    storeCreated: false,
    opens: 0,
    closes: 0,
  };

  function request<T>(tx: Record<string, unknown>, kind: Failure, produce: () => T) {
    const req: Record<string, unknown> = {};
    tx.pending = ((tx.pending as number | undefined) ?? 0) + 1;
    queueMicrotask(() => {
      if (state.failures.has(kind)) {
        tx.error = new Error(`${kind} failed`);
        (tx.onerror as (() => void) | undefined)?.();
        return;
      }
      if (state.failures.has('abort')) {
        tx.error = new Error('aborted');
        (tx.onabort as (() => void) | undefined)?.();
        return;
      }
      req.result = produce();
      (req.onsuccess as (() => void) | undefined)?.();
      tx.pending = (tx.pending as number) - 1;
      if (tx.pending === 0) {
        (tx.oncomplete as (() => void) | undefined)?.();
      }
    });
    return req;
  }

  const db = {
    createObjectStore: () => {
      state.storeCreated = true;
    },
    close: () => {
      state.closes++;
    },
    transaction: () => {
      const tx: Record<string, unknown> = {};
      tx.objectStore = () => ({
        get: (key: string) => request(tx, 'get', () => records.get(key)),
        put: (value: unknown, key: string) =>
          request(tx, 'put', () => {
            records.set(key, value);
            return key;
          }),
        delete: (key: string) =>
          request(tx, 'delete', () => {
            records.delete(key);
            return undefined;
          }),
      });
      return tx;
    },
  };

  vi.stubGlobal('indexedDB', {
    open: () => {
      state.opens++;
      const req: Record<string, unknown> = {};
      queueMicrotask(() => {
        if (state.failures.has('open')) {
          req.error = new Error('open failed');
          (req.onerror as () => void)();
          return;
        }
        req.result = db;
        if (!state.storeCreated) {
          (req.onupgradeneeded as () => void)();
        }
        (req.onsuccess as () => void)();
      });
      return req;
    },
  });

  return state;
}

async function makeKeyPair(extractable = false): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey({ name: 'Ed25519' }, extractable, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
}

async function makeSession(sessionId = 'session-1', extractable = false): Promise<StoredSession> {
  const { privateKey, publicKey } = await makeKeyPair(extractable);
  return { sessionId, privateKey, publicKey };
}

describe('session key store', () => {
  let idb: ReturnType<typeof installFakeIndexedDB>;

  beforeEach(() => {
    idb = installFakeIndexedDB();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('returns null when nothing is stored', async () => {
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  it('creates the object store on first open only', async () => {
    const store = createSessionKeyStore(SCOPE);
    await store.load();
    expect(idb.storeCreated).toBe(true);
    await store.load();
    expect(idb.opens).toBe(2);
  });

  it('returns the same session it saved', async () => {
    const store = createSessionKeyStore(SCOPE);
    const session = await makeSession();
    await expect(store.save(session)).resolves.toBe(true);
    const loaded = await store.load();
    expect(loaded?.sessionId).toBe(session.sessionId);
    expect(loaded?.privateKey).toBe(session.privateKey);
    expect(loaded?.publicKey).toBe(session.publicKey);
  });

  it('replaces the previous session on save', async () => {
    const store = createSessionKeyStore(SCOPE);
    await store.save(await makeSession('session-1'));
    const second = await makeSession('session-2');
    await store.save(second);
    const loaded = await store.load();
    expect(loaded?.sessionId).toBe('session-2');
    expect(loaded?.privateKey).toBe(second.privateKey);
    expect(idb.records.size).toBe(1);
  });

  it('keeps sessions for different scopes apart', async () => {
    const first = createSessionKeyStore(SCOPE);
    const second = createSessionKeyStore('https://other.example.com');
    const firstSession = await makeSession('session-1');
    const secondSession = await makeSession('session-1');
    await first.save(firstSession);
    await second.save(secondSession);
    expect((await first.load())?.privateKey).toBe(firstSession.privateKey);
    expect((await second.load())?.privateKey).toBe(secondSession.privateKey);
    await first.clear('session-1');
    await expect(first.load()).resolves.toBeNull();
    expect((await second.load())?.privateKey).toBe(secondSession.privateKey);
  });

  it('removes the stored session when clear names it', async () => {
    const store = createSessionKeyStore(SCOPE);
    await store.save(await makeSession('session-1'));
    await store.clear('session-1');
    await expect(store.load()).resolves.toBeNull();
    expect(idb.records.size).toBe(0);
  });

  it('keeps the stored session when clear names a different one', async () => {
    const store = createSessionKeyStore(SCOPE);
    const newer = await makeSession('session-2');
    await store.save(newer);
    await store.clear('session-1');
    expect((await store.load())?.sessionId).toBe('session-2');
  });

  it('closes the database after every operation', async () => {
    const store = createSessionKeyStore(SCOPE);
    await store.save(await makeSession());
    await store.load();
    await store.clear('session-1');
    expect(idb.closes).toBe(idb.opens);
  });

  it.each([
    ['a non-object', 'not a session'],
    ['an object without keys', {}],
    ['a keypair missing its public key', { privateKey: { type: 'private', extractable: false } }],
  ])('ignores a stored value that is %s', async (_label, value) => {
    idb.records.set(SCOPE, value);
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  it('ignores a keypair stored without a session id', async () => {
    idb.records.set(SCOPE, await makeKeyPair());
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  it.each([
    ['empty', ''],
    ['too long', 'x'.repeat(129)],
    ['not a string', 42],
  ])('ignores a stored session whose id is %s', async (_label, sessionId) => {
    const { privateKey, publicKey } = await makeKeyPair();
    idb.records.set(SCOPE, { sessionId, privateKey, publicKey });
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  it('ignores a stored session whose private key is extractable', async () => {
    idb.records.set(SCOPE, await makeSession('session-1', true));
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  it('ignores a stored session whose keys are swapped', async () => {
    const { privateKey, publicKey } = await makeKeyPair();
    idb.records.set(SCOPE, {
      sessionId: 'session-1',
      privateKey: publicKey,
      publicKey: privateKey,
    });
    await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
  });

  describe('when storage fails', () => {
    it.each<Failure>(['open', 'get', 'abort'])(
      'load resolves null on a %s failure',
      async failure => {
        idb.records.set(SCOPE, await makeSession());
        idb.failures.add(failure);
        await expect(createSessionKeyStore(SCOPE).load()).resolves.toBeNull();
      }
    );

    it('save resolves false and leaves no stale session behind', async () => {
      const store = createSessionKeyStore(SCOPE);
      await store.save(await makeSession('session-1'));
      idb.failures.add('put');
      await expect(store.save(await makeSession('session-2'))).resolves.toBe(false);
      idb.failures.clear();
      await expect(store.load()).resolves.toBeNull();
    });

    it('save resolves false when the database cannot be opened', async () => {
      idb.failures.add('open');
      await expect(createSessionKeyStore(SCOPE).save(await makeSession())).resolves.toBe(false);
    });

    it('clear never rejects', async () => {
      idb.records.set(SCOPE, await makeSession('session-1'));
      idb.failures.add('delete');
      await expect(createSessionKeyStore(SCOPE).clear('session-1')).resolves.toBeUndefined();
    });

    it('every operation is safe when indexedDB does not exist', async () => {
      vi.unstubAllGlobals();
      const store = createSessionKeyStore(SCOPE);
      await expect(store.load()).resolves.toBeNull();
      await expect(store.save(await makeSession())).resolves.toBe(false);
      await expect(store.clear('session-1')).resolves.toBeUndefined();
    });
  });
});
