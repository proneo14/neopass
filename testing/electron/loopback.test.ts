import { expect, it } from 'vitest';
import { isLoopbackUrl } from '../../electron/src/main/loopback';

it.each(['http://127.0.0.1:50000', 'http://localhost:8444', 'https://LOCALHOST', 'http://[::1]:8443'])(
  'accepts %s',
  (url) => expect(isLoopbackUrl(url)).toBe(true),
);

it.each([
  'https://vault.example.com',
  'http://192.168.1.5:8443',
  'http://localhost.example.com',
  'http://127.0.0.1.example.com',
  'http://localhost@example.com',
  'http://0.0.0.0:8443',
  'not a url',
  '',
])('rejects %s', (url) => expect(isLoopbackUrl(url)).toBe(false));
