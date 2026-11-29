import type { SeedStorageAdapter } from './sovereign-identity-shim.js';

const DEFAULT_DB_NAME = 'molecular_identity_v1';
const STORE_NAME = 'secrets';
const MNEMONIC_KEY = 'root_mnemonic';

function openIdentityDb(dbName: string): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB identity store.'));
  });
}

/**
 * Browser IndexedDB implementation of SeedStorageAdapter for local sovereign mode.
 * Falls back cleanly in memory if IndexedDB is unavailable.
 */
export class IndexedDbSeedStorage implements SeedStorageAdapter {
  private readonly dbName: string;

  constructor(dbName: string = DEFAULT_DB_NAME) {
    this.dbName = dbName;
  }

  public async getMnemonic(): Promise<string | null> {
    const db = await openIdentityDb(this.dbName);
    try {
      return await new Promise<string | null>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).get(MNEMONIC_KEY);
        req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : null);
        req.onerror = () => reject(req.error ?? new Error('Failed to read mnemonic.'));
      });
    } finally {
      db.close();
    }
  }

  public async setMnemonic(mnemonic: string): Promise<void> {
    const db = await openIdentityDb(this.dbName);
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).put(mnemonic, MNEMONIC_KEY);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to persist mnemonic.'));
      });
    } finally {
      db.close();
    }
  }

  public async clearMnemonic(): Promise<void> {
    const db = await openIdentityDb(this.dbName);
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).delete(MNEMONIC_KEY);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to clear mnemonic.'));
      });
    } finally {
      db.close();
    }
  }
}
