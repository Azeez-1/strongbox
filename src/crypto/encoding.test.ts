import { describe, expect, it } from 'vitest';
import { fromBase64, randomBytes, toBase64, utf8Decode, utf8Encode } from './encoding';

describe('encoding', () => {
  it('round-trips base64 for arbitrary bytes, including large inputs', () => {
    const bytes = randomBytes(100_000);
    expect(fromBase64(toBase64(bytes))).toEqual(bytes);
  });

  it('round-trips unicode text', () => {
    const text = 'pässwörd 🔐 密码';
    expect(utf8Decode(utf8Encode(text))).toBe(text);
  });

  it('produces different random bytes each call', () => {
    expect(toBase64(randomBytes(16))).not.toBe(toBase64(randomBytes(16)));
  });

  it('rejects invalid UTF-8 instead of silently corrupting', () => {
    expect(() => utf8Decode(new Uint8Array([0xff, 0xfe]))).toThrow();
  });
});
