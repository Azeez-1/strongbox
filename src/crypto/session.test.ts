import { beforeAll, describe, expect, it, vi } from 'vitest';
import { fromBase64, toBase64 } from './encoding';
import { Session } from './session';
import {
  InvalidKdfParamsError,
  type KdfParams,
  VaultDecryptError,
  type VaultEnvelope,
} from './types';

// Smallest parameters the library accepts (OWASP minimum), so tests stay fast.
const FAST: KdfParams = { memoryKiB: 19_456, iterations: 2, parallelism: 1 };
const PASSWORD = 'correct horse battery staple';
const DATA = { schemaVersion: 1, items: [{ id: '1', password: 'hunter2' }] };

/** Flip one bit of a base64 field. */
function flipBit(b64: string): string {
  const bytes = fromBase64(b64);
  bytes[0] = bytes[0]! ^ 1;
  return toBase64(bytes);
}

describe('Session: round trip', () => {
  let session: Session;
  let envelope: VaultEnvelope;

  beforeAll(async () => {
    session = await Session.create(PASSWORD, FAST);
    envelope = await session.seal(DATA);
  });

  it('decrypts what it encrypted', async () => {
    expect(await session.unseal(envelope)).toEqual(DATA);
  });

  it('unlocks a stored envelope with the right password', async () => {
    const { data } = await Session.unlock(PASSWORD, envelope);
    expect(data).toEqual(DATA);
  });

  it('never stores plaintext in the envelope', () => {
    expect(JSON.stringify(envelope)).not.toContain('hunter2');
  });

  it('uses a fresh nonce for every encryption', async () => {
    const again = await session.seal(DATA);
    expect(again.nonce).not.toBe(envelope.nonce);
    expect(again.ciphertext).not.toBe(envelope.ciphertext);
  });
});

describe('Session: attacks (threat A1, A2)', () => {
  let session: Session;
  let envelope: VaultEnvelope;

  beforeAll(async () => {
    session = await Session.create(PASSWORD, FAST);
    envelope = await session.seal(DATA);
  });

  it('rejects the wrong master password', async () => {
    await expect(Session.unlock('wrong password', envelope)).rejects.toBeInstanceOf(
      VaultDecryptError,
    );
  });

  it('rejects a modified ciphertext', async () => {
    const bad = { ...envelope, ciphertext: flipBit(envelope.ciphertext) };
    await expect(session.unseal(bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('rejects a modified nonce', async () => {
    const bad = { ...envelope, nonce: flipBit(envelope.nonce) };
    await expect(session.unseal(bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('rejects a truncated ciphertext', async () => {
    const bad = { ...envelope, ciphertext: envelope.ciphertext.slice(0, 20) };
    await expect(session.unseal(bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('rejects edited KDF params next to the ciphertext (header is authenticated)', async () => {
    const bad = {
      ...envelope,
      kdf: { ...envelope.kdf, params: { ...envelope.kdf.params, iterations: 3 } },
    };
    await expect(session.unseal(bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('rejects an edited salt', async () => {
    const bad = { ...envelope, kdf: { ...envelope.kdf, salt: flipBit(envelope.kdf.salt) } };
    await expect(Session.unlock(PASSWORD, bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('rejects an unsupported version', async () => {
    const bad = { ...envelope, version: 2 } as unknown as VaultEnvelope;
    await expect(session.unseal(bad)).rejects.toBeInstanceOf(VaultDecryptError);
  });

  it('gives wrong-password and tampering the same error message (no oracle)', async () => {
    const wrongPassword = await Session.unlock('nope', envelope).catch((e: Error) => e.message);
    const tampered = await session
      .unseal({ ...envelope, ciphertext: flipBit(envelope.ciphertext) })
      .catch((e: Error) => e.message);
    expect(wrongPassword).toBe(tampered);
  });
});

describe('Session: key handling (threat A3)', () => {
  it('derives non-extractable keys', async () => {
    const spy = vi.spyOn(crypto.subtle, 'deriveKey');
    await Session.create(PASSWORD, FAST);
    expect(spy).toHaveBeenCalled();
    const extractableFlag = spy.mock.calls[0]![3];
    expect(extractableFlag).toBe(false);
    spy.mockRestore();
  });

  it('exposes no key material on the object', async () => {
    const session = await Session.create(PASSWORD, FAST);
    expect(Object.keys(session)).toEqual(['kdf']);
    expect(JSON.stringify(session)).not.toMatch(/key/i);
  });

  it('refuses to work after lock()', async () => {
    const session = await Session.create(PASSWORD, FAST);
    session.lock();
    expect(session.isLocked).toBe(true);
    await expect(session.seal(DATA)).rejects.toThrow('locked');
    await expect(session.deriveAuthKey()).rejects.toThrow('locked');
  });
});

describe('Session: auth key for future sync', () => {
  it('is 32 bytes and deterministic for the same password and salt', async () => {
    const a = await Session.create(PASSWORD, FAST);
    const b = await Session.derive(PASSWORD, a.kdf);
    const keyA = await a.deriveAuthKey();
    expect(keyA).toHaveLength(32);
    expect(toBase64(keyA)).toBe(toBase64(await b.deriveAuthKey()));
  });

  it('changes with the password and with the salt', async () => {
    const a = await Session.create(PASSWORD, FAST);
    const otherPassword = await Session.derive('different', a.kdf);
    const otherSalt = await Session.create(PASSWORD, FAST);
    const base = toBase64(await a.deriveAuthKey());
    expect(toBase64(await otherPassword.deriveAuthKey())).not.toBe(base);
    expect(toBase64(await otherSalt.deriveAuthKey())).not.toBe(base);
  });
});

describe('Session: password handling', () => {
  it('treats composed and decomposed unicode as the same password', async () => {
    const composed = 'caf\u00e9-pass';
    const decomposed = 'cafe\u0301-pass';
    const session = await Session.create(composed, FAST);
    const envelope = await session.seal(DATA);
    const { data } = await Session.unlock(decomposed, envelope);
    expect(data).toEqual(DATA);
  });

  it('refuses weak KDF parameters', async () => {
    await expect(
      Session.create(PASSWORD, { memoryKiB: 1024, iterations: 1, parallelism: 1 }),
    ).rejects.toBeInstanceOf(InvalidKdfParamsError);
  });

  it('refuses a hostile envelope that demands huge memory', async () => {
    const session = await Session.create(PASSWORD, FAST);
    const envelope = await session.seal(DATA);
    const hostile = {
      ...envelope,
      kdf: { ...envelope.kdf, params: { ...FAST, memoryKiB: 4_000_000 } },
    };
    await expect(Session.unlock(PASSWORD, hostile)).rejects.toBeInstanceOf(
      InvalidKdfParamsError,
    );
  });
});
