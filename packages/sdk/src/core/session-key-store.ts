/**
 * Persists the session id and signing keypair across page reloads.
 *
 * The private key is a non-extractable CryptoKey: IndexedDB stores the key
 * handle by structured clone, so page script can use it but never read its
 * bytes. Every operation is best-effort. When IndexedDB is unavailable the
 * session still works but does not survive a reload.
 */

const DB_NAME = 'ignoti';
const STORE_NAME = 'session';
const MAX_SESSION_ID_LENGTH = 128;

export interface StoredSession {
  sessionId: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface SessionKeyStore {
  /** Resolves null when nothing is stored or storage is unavailable. */
  load(): Promise<StoredSession | null>;
  /** Resolves false when the session could not be stored; nothing is left stored. */
  save(session: StoredSession): Promise<boolean>;
  /** Deletes the stored session only when it is `sessionId`, so a stale tab never removes a newer login. */
  clear(sessionId: string): Promise<void>;
}

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE_NAME);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function run<T>(
  mode: IDBTransactionMode,
  operation: (store: IDBObjectStore) => IDBRequest<T>
): Promise<T> {
  const db = await openDatabase();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, mode);
      const request = operation(tx.objectStore(STORE_NAME));
      tx.oncomplete = () => resolve(request.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

function isStoredSession(value: unknown): value is StoredSession {
  const record = value as Partial<StoredSession> | null | undefined;
  return (
    typeof record?.sessionId === 'string' &&
    record.sessionId.length > 0 &&
    record.sessionId.length <= MAX_SESSION_ID_LENGTH &&
    record.privateKey?.type === 'private' &&
    record.privateKey.extractable === false &&
    record.publicKey?.type === 'public'
  );
}

/** `scope` names the record, so sessions on different Ignoti servers do not collide. */
export function createSessionKeyStore(scope: string): SessionKeyStore {
  const remove = async (): Promise<void> => {
    try {
      await run('readwrite', store => store.delete(scope));
    } catch {
      // Best-effort.
    }
  };

  return {
    async load() {
      try {
        const value = await run('readonly', store => store.get(scope));
        return isStoredSession(value) ? value : null;
      } catch {
        return null;
      }
    },

    async save(session) {
      try {
        await run('readwrite', store =>
          store.put(
            {
              sessionId: session.sessionId,
              privateKey: session.privateKey,
              publicKey: session.publicKey,
            },
            scope
          )
        );
        return true;
      } catch {
        // A stale session must not outlive a failed write.
        await remove();
        return false;
      }
    },

    async clear(sessionId) {
      try {
        await run('readwrite', store => {
          const request = store.get(scope);
          request.onsuccess = () => {
            const value = request.result as Partial<StoredSession> | undefined;
            if (value?.sessionId === sessionId) {
              store.delete(scope);
            }
          };
          return request;
        });
      } catch {
        // Best-effort.
      }
    },
  };
}
