// src/lib/secure-storage.ts
import BVaultDB from './bvault-db.js';
import { decryptWithKey, encryptWithKey } from './crypto.js';
import { EncryptionError, DecryptionError } from './errors.js';
import { getOrCreateKey, destroyKey, resetKeyCache } from './keystore.js';
import { clearLegacyData } from './migration.js';
import {
  announceKeyDestruction,
  checkKeyLifecycle,
  stopWatchingKeyLifecycle,
  watchKeyLifecycle,
} from './key-lifecycle.js';

let isInitialized = false;
let storageKey: CryptoKey | null = null;
let keyLossReported = false;
let initPromise: Promise<void> | null = null;

const invalidateKey = (): void => {
  isInitialized = false;
  storageKey = null;
  keyLossReported = false;
  resetKeyCache();
};

const watchLifecycle = (): void => {
  watchKeyLifecycle(() => {
    invalidateKey();
    // sessionStorage belongs to this tab, so the destroying tab cannot clear it.
    try {
      secureSessionStorage.clear();
    } catch {
      // Key handles have already been invalidated if storage access is denied.
    }
  });
};

/**
 * Prefix applied to every key bVault writes.
 *
 * Values live in the same namespace as the rest of the application's storage,
 * so the prefix keeps bVault from colliding with — or clearing — data written
 * by other code.
 */
const KEY_PREFIX = 'bv1:';

/**
 * Returns the requested Storage object, or throws a useful error when the
 * module is loaded outside a browser.
 *
 * Read lazily: touching `localStorage` at module scope makes importing
 * bvault-js throw during server-side rendering.
 */
const getStorage = (target: 'local' | 'session'): Storage => {
  const storage =
    typeof globalThis !== 'undefined'
      ? target === 'local'
        ? globalThis.localStorage
        : globalThis.sessionStorage
      : undefined;

  if (!storage) {
    throw new Error(
      `${target}Storage is unavailable. bvault-js requires a browser environment.`,
    );
  }

  return storage;
};

/**
 * Initializes secure storage.
 *
 * Loads the encryption key for this origin, generating one on first use, and
 * clears any data left by v0.x. Must be called once before the storage
 * wrappers are used.
 *
 * The key is generated non-extractable: its raw bytes are never exposed to
 * JavaScript, so it cannot be copied out of the browser and used elsewhere.
 *
 * @example
 * ```ts
 * await initializeSecureStorage();
 * await secureLocalStorage.setItem('user', { id: 1, name: 'Alice' });
 * ```
 *
 * @returns {Promise<void>}
 * @throws {Error} If the key cannot be loaded or generated.
 */
export const initializeSecureStorage = async (): Promise<void> => {
  watchLifecycle();
  const revision = checkKeyLifecycle();
  if (isInitialized) return;

  // Concurrent callers (StrictMode's double effect, two entry points) share one
  // run. The promise is cleared when it settles, so a failure can be retried.
  initPromise ??= runInitialization(revision).finally(() => {
    initPromise = null;
  });

  await initPromise;
};

const runInitialization = async (revision: string | null): Promise<void> => {
  try {
    await clearLegacyData();
    await BVaultDB.initialize();
    const key = await getOrCreateKey();
    checkKeyLifecycle(revision);
    storageKey = key;
    isInitialized = true;
  } catch (error) {
    const caughtError = error as Error;
    console.error('SecureStorage initialization failed:', caughtError.message);
    throw new Error(
      `Secure storage initialization failed: ${caughtError.message}`,
    );
  }
};

/**
 * Returns the active key, or throws if the library has not been initialized.
 */
const requireKey = (): CryptoKey => {
  checkKeyLifecycle();
  if (!isInitialized || !storageKey) {
    throw new Error(
      'Secure storage not initialized. Call initializeSecureStorage() first.',
    );
  }
  return storageKey;
};

/**
 * Converts a value to a string representation before encryption.
 *
 * @param {unknown} value - Any value to be stringified.
 * @returns {string}
 */
const processValue = (value: unknown): string => {
  if (typeof value === 'object' && value !== null) return JSON.stringify(value);
  return String(value);
};

/**
 * Warns once when the key has gone but ciphertext remains, which happens when
 * site data is cleared or the browser evicts IndexedDB. Every stored value is
 * unreadable at that point; nothing is deleted, so the caller can decide.
 */
const reportPossibleKeyLoss = async (): Promise<void> => {
  if (keyLossReported) return;
  keyLossReported = true;
  console.warn(
    'bvault-js: stored values could not be decrypted. The encryption key may ' +
      'have been evicted or cleared, which makes previously stored data ' +
      'permanently unreadable. Stored values have been left untouched.',
  );
};

// ---------- Generic creators so we don't duplicate logic ----------

/**
 * Creates a secure setItem wrapper.
 *
 * Only encryption failures become `EncryptionError`. Errors from the storage
 * write itself (e.g. `QuotaExceededError`, `SecurityError`) propagate unchanged
 * so callers can tell "storage full" from "crypto failed".
 */
function createSecureSetItem(target: 'local' | 'session') {
  return async (key: string, value: unknown): Promise<void> => {
    const cryptoKey = requireKey();

    let payload: string;
    try {
      payload = await encryptWithKey(processValue(value), cryptoKey);
    } catch (error) {
      throw new EncryptionError(`Failed to encrypt key "${key}"`, {
        cause: error,
        context: { target, key },
      });
    }

    // Encryption yields to the browser. Destruction may have happened while
    // it was running, so never persist ciphertext under that stale handle.
    if (requireKey() !== cryptoKey) {
      throw new Error(
        'Secure storage key changed. Initialize again before writing.',
      );
    }
    getStorage(target).setItem(KEY_PREFIX + key, payload);
  };
}

/**
 * Creates a secure getItem wrapper.
 *
 * Returns `null` when a value cannot be decrypted. The stored value is never
 * removed on failure: a transient error or a missing key would otherwise
 * destroy data the caller may still be able to recover.
 */
function createSecureGetItem(target: 'local' | 'session') {
  return async (key: string): Promise<string | null> => {
    const cryptoKey = requireKey();

    const payload = getStorage(target).getItem(KEY_PREFIX + key);
    if (payload === null) return null;

    let value: string;
    try {
      value = await decryptWithKey(payload, cryptoKey);
    } catch (error) {
      if (error instanceof DecryptionError) {
        console.error(`Decryption failed for key "${key}":`, error.message);
        await reportPossibleKeyLoss();
      } else {
        console.error(`Data retrieval failed for key "${key}":`, error);
      }
      return null;
    }
    if (requireKey() !== cryptoKey) {
      throw new Error(
        'Secure storage key changed. Initialize again before reading.',
      );
    }
    return value;
  };
}

/**
 * Creates a secure removeItem wrapper.
 */
function createSecureRemoveItem(target: 'local' | 'session') {
  return (key: string): void => {
    getStorage(target).removeItem(KEY_PREFIX + key);
  };
}

/**
 * Returns all raw storage keys belonging to bVault in the target storage.
 */
function getOwnedRawKeys(target: 'local' | 'session'): string[] {
  const storage = getStorage(target);
  const owned: string[] = [];

  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key?.startsWith(KEY_PREFIX)) owned.push(key);
  }

  return owned;
}

/**
 * Creates a secure clear wrapper.
 *
 * Removes only bVault's own entries, leaving the rest of the application's
 * storage alone.
 */
function createSecureClear(target: 'local' | 'session') {
  return (): void => {
    const storage = getStorage(target);
    const owned = getOwnedRawKeys(target);
    owned.forEach((key) => storage.removeItem(key));
  };
}

/**
 * Lists bVault-owned keys, with the prefix removed, for `keys()` and `length`.
 *
 * Returns an empty list outside a browser, so reading `length` during
 * server-side rendering does not throw. In a browser, storage errors such as
 * `SecurityError` propagate, as they do from the other wrapper methods.
 */
function listOwnedKeys(target: 'local' | 'session'): string[] {
  if (typeof window === 'undefined') return [];

  // A tab that missed another tab's destruction clears its stale session
  // entries here, so they are not listed. Not done in getOwnedRawKeys: the
  // lifecycle callback calls clear(), which would re-enter this check.
  try {
    checkKeyLifecycle();
  } catch {
    // Destruction is in progress. Listing is still safe; reads are not.
  }

  return getOwnedRawKeys(target).map((key) => key.slice(KEY_PREFIX.length));
}

/**
 * Creates a secure keys wrapper.
 *
 * Returns an array of all bVault-owned keys with the prefix removed.
 */
function createSecureKeys(target: 'local' | 'session') {
  return (): string[] => listOwnedKeys(target);
}

// ---------- LocalStorage Secure Wrapper ----------
/**
 * Secure wrapper around `localStorage`.
 * Values are encrypted with a key that cannot be exported from the browser.
 */
export const secureLocalStorage = {
  setItem: createSecureSetItem('local'),
  getItem: createSecureGetItem('local'),
  removeItem: createSecureRemoveItem('local'),
  clear: createSecureClear('local'),
  keys: createSecureKeys('local'),
  get length(): number {
    return listOwnedKeys('local').length;
  },
};

// Non-enumerable, like Storage.length, so spreading or serializing the wrapper
// does not touch storage.
Object.defineProperty(secureLocalStorage, 'length', {
  enumerable: false,
});

// ---------- SessionStorage Secure Wrapper ----------
/**
 * Secure wrapper around `sessionStorage`.
 * Values are encrypted with a key that cannot be exported from the browser.
 */
export const secureSessionStorage = {
  setItem: createSecureSetItem('session'),
  getItem: createSecureGetItem('session'),
  removeItem: createSecureRemoveItem('session'),
  clear: createSecureClear('session'),
  keys: createSecureKeys('session'),
  get length(): number {
    return listOwnedKeys('session').length;
  },
};

Object.defineProperty(secureSessionStorage, 'length', {
  enumerable: false,
});

/**
 * Returns true if secure storage has been initialized.
 *
 * @returns {boolean}
 */
export const isSecureStorageInitialized = (): boolean => {
  try {
    checkKeyLifecycle();
    return isInitialized;
  } catch {
    return false;
  }
};

/**
 * Deletes the encryption key and every value stored under it.
 *
 * Intended for logout or account switching. There is no recovery path — once
 * the key is gone, any remaining ciphertext is permanently unreadable.
 *
 * @returns {Promise<void>}
 */
export const destroySecureStorage = async (): Promise<void> => {
  watchLifecycle();
  secureLocalStorage.clear();
  secureSessionStorage.clear();
  announceKeyDestruction(true);
  invalidateKey();
  try {
    await destroyKey();
  } finally {
    announceKeyDestruction(false);
    // Also remove writes that raced an overlapping destruction in another tab.
    secureLocalStorage.clear();
    secureSessionStorage.clear();
  }
};

/**
 * Resets in-memory state so the next initialization behaves like a fresh page
 * load. Does not touch stored data or the persisted key.
 *
 * @internal
 */
export const resetSecureStorageState = (): void => {
  invalidateKey();
  stopWatchingKeyLifecycle();
  initPromise = null;
};
