import { expect, it, vi } from 'vitest';

class FakeStorage {
  [key: string]: unknown;
  getItem(key: string) { return Object.hasOwn(this, key) ? this[key] : null; }
  setItem(key: string, value: string) { this[key] = value; }
  removeItem(key: string) { delete this[key]; }
}

it('moves pre-rename settings to the new prefix without overwriting newer ones', async () => {
  const storage = new FakeStorage();
  storage.setItem('lgi-pass-theme', 'light');
  storage.setItem('lgi-pass-sync', 'old');
  storage.setItem('neopass-sync', 'new');
  storage.setItem('unrelated', 'x');
  vi.stubGlobal('localStorage', storage);

  await import('../../electron/src/renderer/utils/migrateStorage');

  expect({ ...storage }).toEqual({ 'neopass-theme': 'light', 'neopass-sync': 'new', unrelated: 'x' });
  vi.unstubAllGlobals();
});
