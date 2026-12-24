import {
  type Bytes,
  fromBase64,
  randomBytes,
  toBase64,
  utf8Decode,
  utf8Encode,
} from './encoding';
import { deriveKeyMaterial, validateKdfParams } from './kdf';
import {
  DEFAULT_KDF_PARAMS,
  type KdfHeader,
  type KdfParams,
  VaultDecryptError,
  type VaultEnvelope,
} from './types';

const SALT_BYTES = 16;
const NONCE_BYTES = 12;
const NO_SALT = new Uint8Array(0);
const INFO_ENC = utf8Encode('strongbox/v1/vault-encryption');
const INFO_AUTH = utf8Encode('strongbox/v1/server-auth');

/**
 * Binds the ciphertext to its header. If anyone edits the version, algorithm,
 * KDF params or salt stored next to the ciphertext, decryption fails.
 */
function headerAad(version: number, kdf: KdfHeader): Bytes {
  return utf8Encode(
    JSON.stringify({
      v: version,
      alg: kdf.algorithm,
      m: kdf.params.memoryKiB,
      t: kdf.params.iterations,
      p: kdf.params.parallelism,
      salt: kdf.salt,
    }),
  );
}

/**
 * An unlocked vault. Holds only non-extractable CryptoKeys: code running in
 * the page can ask them to encrypt/decrypt while unlocked, but cannot read the
 * raw key bytes out and ship them elsewhere.
 */
export class Session {
  readonly kdf: KdfHeader;
  #hkdfKey: CryptoKey | null;
  #encKey: CryptoKey | null;

  private constructor(kdf: KdfHeader, hkdfKey: CryptoKey, encKey: CryptoKey) {
    this.kdf = kdf;
    this.#hkdfKey = hkdfKey;
    this.#encKey = encKey;
  }

  /** New vault: fresh random salt. */
  static async create(
    password: string,
    params: KdfParams = DEFAULT_KDF_PARAMS,
  ): Promise<Session> {
    validateKdfParams(params);
    const kdf: KdfHeader = {
      algorithm: 'argon2id',
      params: { ...params },
      salt: toBase64(randomBytes(SALT_BYTES)),
    };
    return Session.derive(password, kdf);
  }

  /** Existing vault: reuse the salt and params from its stored header. */
  static async derive(password: string, kdf: KdfHeader): Promise<Session> {
    if (kdf.algorithm !== 'argon2id') throw new VaultDecryptError();
    const material = await deriveKeyMaterial(password, fromBase64(kdf.salt), kdf.params);
    try {
      const hkdfKey = await crypto.subtle.importKey('raw', material, 'HKDF', false, [
        'deriveKey',
        'deriveBits',
      ]);
      const encKey = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: NO_SALT, info: INFO_ENC },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false, // non-extractable
        ['encrypt', 'decrypt'],
      );
      return new Session(kdf, hkdfKey, encKey);
    } finally {
      material.fill(0);
    }
  }

  /** Convenience: derive from the envelope's header and decrypt in one step. */
  static async unlock<T = unknown>(
    password: string,
    envelope: VaultEnvelope,
  ): Promise<{ session: Session; data: T }> {
    const session = await Session.derive(password, envelope.kdf);
    const data = await session.unseal<T>(envelope);
    return { session, data };
  }

  /** Encrypt data with a fresh random nonce. Call on every save. */
  async seal(data: unknown): Promise<VaultEnvelope> {
    const key = this.requireKey();
    const nonce = randomBytes(NONCE_BYTES);
    const plaintext = utf8Encode(JSON.stringify(data));
    try {
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: headerAad(1, this.kdf) },
        key,
        plaintext,
      );
      return {
        version: 1,
        kdf: this.kdf,
        nonce: toBase64(nonce),
        ciphertext: toBase64(new Uint8Array(ciphertext)),
      };
    } finally {
      plaintext.fill(0);
    }
  }

  /** Decrypt and authenticate. Any failure throws the same VaultDecryptError. */
  async unseal<T = unknown>(envelope: VaultEnvelope): Promise<T> {
    const key = this.requireKey();
    try {
      if (envelope.version !== 1) throw new Error('unsupported version');
      const plaintext = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: fromBase64(envelope.nonce),
            additionalData: headerAad(envelope.version, envelope.kdf),
          },
          key,
          fromBase64(envelope.ciphertext),
        ),
      );
      try {
        return JSON.parse(utf8Decode(plaintext)) as T;
      } finally {
        plaintext.fill(0);
      }
    } catch {
      throw new VaultDecryptError();
    }
  }

  /**
   * 32 bytes for authenticating to a sync server (milestone 4). Derived with a
   * different HKDF label than the encryption key, so knowing one reveals
   * nothing about the other. The server must store only a hash of this value.
   */
  async deriveAuthKey(): Promise<Bytes> {
    if (!this.#hkdfKey) throw new Error('Session is locked');
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: NO_SALT, info: INFO_AUTH },
      this.#hkdfKey,
      256,
    );
    return new Uint8Array(bits);
  }

  get isLocked(): boolean {
    return this.#encKey === null;
  }

  /**
   * Drops every key reference so the garbage collector can reclaim them.
   * JavaScript cannot guarantee memory is overwritten; see THREAT_MODEL.md.
   */
  lock(): void {
    this.#encKey = null;
    this.#hkdfKey = null;
  }

  private requireKey(): CryptoKey {
    if (!this.#encKey) throw new Error('Session is locked');
    return this.#encKey;
  }
}
