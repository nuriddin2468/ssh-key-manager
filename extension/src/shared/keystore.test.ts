import { beforeEach, describe, expect, it } from 'vitest';
import {
  disconnectedByApp,
  forgetPairing,
  loadPairing,
  type Pairing,
  savePairing,
} from './keystore';

/** Just enough IndexedDB for the keystore: one database, one store, kept in memory. */
function memoryIndexedDB() {
  const store = new Map<IDBValidKey, unknown>();
  const answer = <T>(result: T) => {
    const request = { result } as { result: T; onsuccess?: () => void };
    queueMicrotask(() => request.onsuccess?.());
    return request;
  };
  const objectStore = {
    get: (key: IDBValidKey) => answer(structuredClone(store.get(key))),
    put: (value: unknown, key: IDBValidKey) => {
      store.set(key, structuredClone(value));
      return answer(key);
    },
    delete: (key: IDBValidKey) => {
      store.delete(key);
      return answer(undefined);
    },
  };
  const db = {
    createObjectStore: () => objectStore,
    transaction: () => ({ objectStore: () => objectStore }),
    close: () => undefined,
  };
  return {
    open: () => {
      const request = { result: db } as {
        result: typeof db;
        onupgradeneeded?: () => void;
        onsuccess?: () => void;
      };
      queueMicrotask(() => {
        request.onupgradeneeded?.();
        request.onsuccess?.();
      });
      return request;
    },
  };
}

const PAIRING = { clientId: 'c1', pairedAt: 1 } as Pairing;

beforeEach(() => {
  (globalThis as { indexedDB?: unknown }).indexedDB = memoryIndexedDB();
});

describe('the pairing', () => {
  it('is kept and forgotten', async () => {
    expect(await loadPairing()).toBeNull();
    await savePairing(PAIRING);
    expect(await loadPairing()).toEqual(PAIRING);
    await forgetPairing();
    expect(await loadPairing()).toBeNull();
  });

  it('remembers that the app disconnected this browser, until it connects again', async () => {
    await savePairing(PAIRING);
    expect(await disconnectedByApp()).toBe(false);
    await forgetPairing(true);
    expect(await loadPairing()).toBeNull();
    expect(await disconnectedByApp()).toBe(true);
    await savePairing(PAIRING);
    expect(await disconnectedByApp()).toBe(false);
  });

  it('forgets that once the user disconnects it here', async () => {
    await forgetPairing(true);
    await forgetPairing();
    expect(await disconnectedByApp()).toBe(false);
  });
});
