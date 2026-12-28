// Settings were stored under "lgi-pass-" before v1.0.7. Import this before any store reads localStorage.
const OLD_PREFIX = 'lgi-pass-';

for (const key of Object.keys(localStorage)) {
  if (!key.startsWith(OLD_PREFIX)) continue;
  const newKey = `neopass-${key.slice(OLD_PREFIX.length)}`;
  if (localStorage.getItem(newKey) === null) {
    localStorage.setItem(newKey, localStorage.getItem(key) ?? '');
  }
  localStorage.removeItem(key);
}

export {};
