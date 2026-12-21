// test/secure-storage.test.ts

import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  EncryptionError,
  initializeSecureStorage,
  isSecureStorageInitialized,
  secureLocalStorage,
  secureSessionStorage,
  destroySecureStorage,
} from '../src/index.js';
import BVaultDB from '../src/lib/bvault-db.js';
import { decryptWithKey, encryptWithKey } from '../src/lib/crypto.js';
import { resetSecureStorageState } from '../src/lib/secure-storage.js';
import {
  getOrCreateKey,
  destroyKey,
  hasKey,
  resetKeyCache,
} from '../src/lib/keystore.js';

const PREFIX = 'bv1:';

const freshStart = async () => {
  localStorage.clear();
  sessionStorage.clear();
  resetSecureStorageState();
  await initializeSecureStorage();
};

describe('secure storage', () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await freshStart();
  });

  describe('the key', () => {
    it('is not extractable — exportKey must reject', async () => {
      const key = await getOrCreateKey();
      expect(key.extractable).toBe(false);
      await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow();
      await expect(crypto.subtle.exportKey('jwk', key)).rejects.toThrow();
    });

    it('persists across a simulated page reload', async () => {
      await secureLocalStorage.setItem('token', 'abc123');

      resetSecureStorageState();
      await initializeSecureStorage();

      expect(await secureLocalStorage.getItem('token')).toBe('abc123');
    });
  });

  describe('round-trip', () => {
    it('stores and retrieves a string', async () => {
      await secureLocalStorage.setItem('key', 'value');
      expect(await secureLocalStorage.getItem('key')).toBe('value');
    });

    it('stores and retrieves an object as JSON', async () => {
      const profile = { username: 'alice', email: 'alice@example.com' };
      await secureLocalStorage.setItem('profile', profile);
      expect(
        JSON.parse((await secureLocalStorage.getItem('profile'))!),
      ).toEqual(profile);
    });

    it('works for sessionStorage independently', async () => {
      await secureSessionStorage.setItem('k', 'session-value');
      expect(await secureSessionStorage.getItem('k')).toBe('session-value');
      expect(await secureLocalStorage.getItem('k')).toBeNull();
    });

    it('returns null for a key that was never set', async () => {
      expect(await secureLocalStorage.getItem('absent')).toBeNull();
    });
  });

  describe('nothing readable at rest', () => {
    it('leaves no plaintext in the raw store', async () => {
      await secureLocalStorage.setItem('token', 'super-secret-value');

      expect(localStorage.getItem(PREFIX + 'token')).not.toContain(
        'super-secret-value',
      );
      expect(JSON.stringify(localStorage)).not.toContain('super-secret-value');
      expect(Object.values({ ...localStorage }).join('')).not.toContain(
        'super-secret-value',
      );
    });
  });

  describe('key loss', () => {
    it('returns null and does NOT delete stored values', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      vi.spyOn(console, 'error').mockImplementation(() => {});

      await secureLocalStorage.setItem('token', 'abc123');
      const ciphertext = localStorage.getItem(PREFIX + 'token');

      // Simulate eviction: the key is gone, the ciphertext remains.
      await destroyKey();
      resetSecureStorageState();
      await initializeSecureStorage();

      expect(await secureLocalStorage.getItem('token')).toBeNull();
      expect(localStorage.getItem(PREFIX + 'token')).toBe(ciphertext);
      expect(warn).toHaveBeenCalled();
    });

    it('warns about possible key loss only once', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      vi.spyOn(console, 'error').mockImplementation(() => {});

      await secureLocalStorage.setItem('a', '1');
      await secureLocalStorage.setItem('b', '2');
      await destroyKey();
      resetSecureStorageState();
      await initializeSecureStorage();

      await secureLocalStorage.getItem('a');
      await secureLocalStorage.getItem('b');

      const lossWarnings = warn.mock.calls.filter((call) =>
        String(call[0]).includes('could not be decrypted'),
      );
      expect(lossWarnings).toHaveLength(1);
    });
  });

  describe('tampering', () => {
    it('returns null rather than garbage', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {});
      vi.spyOn(console, 'warn').mockImplementation(() => {});

      await secureLocalStorage.setItem('token', 'abc123');
      const raw = localStorage.getItem(PREFIX + 'token')!;
      localStorage.setItem(PREFIX + 'token', raw.slice(0, -4) + 'AAAA');

      expect(await secureLocalStorage.getItem('token')).toBeNull();
    });
  });

  describe('concurrent first-run initialization', () => {
    // A fresh copy of keystore.ts has its own in-memory state, like a separate
    // tab, but talks to the same (fake) IndexedDB.
    const openTab = async () => {
      vi.resetModules();
      return import('../src/lib/keystore.js');
    };

    beforeEach(async () => {
      await destroyKey();
      resetSecureStorageState();
    });

    it('generates one key when initialized twice at once', async () => {
      const generate = vi.spyOn(crypto.subtle, 'generateKey');

      await Promise.all([initializeSecureStorage(), initializeSecureStorage()]);

      expect(generate).toHaveBeenCalledTimes(1);
      expect(isSecureStorageInitialized()).toBe(true);
    });

    it('lets two tabs on first visit share the persisted key', async () => {
      const tabA = await openTab();
      const tabB = await openTab();

      const [keyA, keyB] = await Promise.all([
        tabA.getOrCreateKey(),
        tabB.getOrCreateKey(),
      ]);

      const fromA = await encryptWithKey('from-a', keyA);
      const fromB = await encryptWithKey('from-b', keyB);

      // Each tab can read what the other wrote...
      expect(await decryptWithKey(fromA, keyB)).toBe('from-a');
      expect(await decryptWithKey(fromB, keyA)).toBe('from-b');

      // ...and so can a reload, which reads whatever IndexedDB kept.
      const reloaded = await (await openTab()).getOrCreateKey();
      expect(await decryptWithKey(fromA, reloaded)).toBe('from-a');
      expect(await decryptWithKey(fromB, reloaded)).toBe('from-b');
    });

    it('clears the pending promise when initialization fails', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {});
      vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValueOnce(
        new Error('boom'),
      );

      await expect(initializeSecureStorage()).rejects.toThrow(
        /initialization failed/,
      );

      await initializeSecureStorage();
      expect(isSecureStorageInitialized()).toBe(true);
    });

    it('propagates errors other than ConstraintError without re-reading', async () => {
      const getData = vi.spyOn(BVaultDB, 'getData');
      vi.spyOn(BVaultDB, 'addData').mockRejectedValueOnce(new Error('disk'));

      await expect(getOrCreateKey()).rejects.toThrow('disk');

      // Only the initial lookup ran; a non-constraint failure is not retried.
      expect(getData).toHaveBeenCalledTimes(1);

      // The failure was neither cached nor left pending, so a retry succeeds.
      await expect(getOrCreateKey()).resolves.toBeDefined();
      expect(await hasKey()).toBe(true);
    });

    it('adopts the stored key when add() loses with a ConstraintError', async () => {
      const stored = await getOrCreateKey();
      const ciphertext = await encryptWithKey('x', stored);
      resetKeyCache();

      // Simulate this lookup running before the other writer's key landed.
      vi.spyOn(BVaultDB, 'getData').mockResolvedValueOnce(undefined);

      const adopted = await getOrCreateKey();

      expect(await decryptWithKey(ciphertext, adopted)).toBe('x');
    });
  });

  describe('storage errors', () => {
    it('propagates a quota error unchanged instead of EncryptionError', async () => {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('storage full', 'QuotaExceededError');
      });

      const err = await secureLocalStorage.setItem('k', 'v').catch((e) => e);

      expect(err).toBeInstanceOf(DOMException);
      expect(err.name).toBe('QuotaExceededError');
      expect(err).not.toBeInstanceOf(EncryptionError);
    });

    it('still reports encryption failures as EncryptionError', async () => {
      vi.spyOn(crypto.subtle, 'encrypt').mockRejectedValue(new Error('boom'));

      await expect(secureLocalStorage.setItem('k', 'v')).rejects.toBeInstanceOf(
        EncryptionError,
      );
    });
  });

  describe('removal', () => {
    it('removes a single value', async () => {
      await secureLocalStorage.setItem('key', 'value');
      secureLocalStorage.removeItem('key');
      expect(await secureLocalStorage.getItem('key')).toBeNull();
    });

    it('clear() removes only bVault entries', async () => {
      localStorage.setItem('other-library-data', 'untouched');
      await secureLocalStorage.setItem('mine', 'encrypted');

      secureLocalStorage.clear();

      expect(await secureLocalStorage.getItem('mine')).toBeNull();
      expect(localStorage.getItem('other-library-data')).toBe('untouched');
    });
  });

  describe('keys and length', () => {
    it('returns empty array and 0 length when empty', () => {
      expect(secureLocalStorage.keys()).toEqual([]);
      expect(secureLocalStorage.length).toBe(0);
      expect(secureSessionStorage.keys()).toEqual([]);
      expect(secureSessionStorage.length).toBe(0);
    });

    it('lists bVault keys without the prefix and tracks length', async () => {
      await secureLocalStorage.setItem('alpha', '1');
      await secureLocalStorage.setItem('beta', '2');

      expect(secureLocalStorage.keys().sort()).toEqual(['alpha', 'beta']);
      expect(secureLocalStorage.length).toBe(2);
    });

    it('excludes non-bVault keys from keys() and length', async () => {
      localStorage.setItem('other-key', 'plain');
      localStorage.setItem('bv0:old', 'legacy');
      await secureLocalStorage.setItem('valid', 'encrypted');

      expect(secureLocalStorage.keys()).toEqual(['valid']);
      expect(secureLocalStorage.length).toBe(1);
    });

    it('updates keys() and length after removeItem and clear', async () => {
      await secureLocalStorage.setItem('k1', 'v1');
      await secureLocalStorage.setItem('k2', 'v2');
      expect(secureLocalStorage.length).toBe(2);

      secureLocalStorage.removeItem('k1');
      expect(secureLocalStorage.keys()).toEqual(['k2']);
      expect(secureLocalStorage.length).toBe(1);

      secureLocalStorage.clear();
      expect(secureLocalStorage.keys()).toEqual([]);
      expect(secureLocalStorage.length).toBe(0);
    });

    it('works independently for secureSessionStorage', async () => {
      sessionStorage.setItem('unrelated', 'plain');
      await secureSessionStorage.setItem('sess1', 'val1');
      await secureSessionStorage.setItem('sess2', 'val2');

      expect(secureSessionStorage.keys().sort()).toEqual(['sess1', 'sess2']);
      expect(secureSessionStorage.length).toBe(2);
      expect(secureLocalStorage.keys()).toEqual([]);
      expect(secureLocalStorage.length).toBe(0);
    });

    it('drops stale session entries after a missed cross-tab destruction', async () => {
      await secureSessionStorage.setItem('stale', 'value');

      // Another tab destroyed the key, and this tab received no event.
      localStorage.setItem(
        'bvault:key-lifecycle',
        JSON.stringify({ id: 'other-tab', destroying: false }),
      );

      expect(secureSessionStorage.keys()).toEqual([]);
      expect(secureSessionStorage.length).toBe(0);
      expect(sessionStorage.getItem(`${PREFIX}stale`)).toBeNull();
    });

    it('still lists entries while another tab is destroying the key', async () => {
      await secureLocalStorage.setItem('kept', 'value');
      localStorage.setItem(
        'bvault:key-lifecycle',
        JSON.stringify({ id: 'other-tab', destroying: true }),
      );

      expect(() => secureLocalStorage.keys()).not.toThrow();
      expect(() => secureLocalStorage.length).not.toThrow();
    });

    it('propagates storage access errors instead of reporting no entries', () => {
      vi.spyOn(globalThis, 'sessionStorage', 'get').mockImplementation(() => {
        throw new DOMException('denied', 'SecurityError');
      });

      expect(() => secureSessionStorage.keys()).toThrow('denied');
      expect(() => secureSessionStorage.length).toThrow('denied');
    });
  });

  describe('initialization guard', () => {
    it('reports initialization state', async () => {
      expect(isSecureStorageInitialized()).toBe(true);
      resetSecureStorageState();
      expect(isSecureStorageInitialized()).toBe(false);
    });

    it('throws when used before initialization', async () => {
      resetSecureStorageState();
      await expect(secureLocalStorage.setItem('k', 'v')).rejects.toThrow(
        /not initialized/,
      );
      await expect(secureLocalStorage.getItem('k')).rejects.toThrow(
        /not initialized/,
      );
    });
  });

  describe('destroySecureStorage', () => {
    it('removes the key and every stored value', async () => {
      await secureLocalStorage.setItem('token', 'abc123');
      await destroySecureStorage();

      expect(await hasKey()).toBe(false);
      expect(localStorage.getItem(PREFIX + 'token')).toBeNull();
      expect(isSecureStorageInitialized()).toBe(false);
    });
  });
});
