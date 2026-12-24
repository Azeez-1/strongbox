export interface KdfParams {
  /** Argon2 memory cost in KiB. */
  memoryKiB: number;
  /** Argon2 time cost (passes). */
  iterations: number;
  /** Argon2 lanes. Fixed at 1 in v1 (hash-wasm computes lanes sequentially). */
  parallelism: number;
}

/** Defaults: 64 MiB, 3 passes. Above the OWASP minimum, still fast on a laptop. */
export const DEFAULT_KDF_PARAMS: KdfParams = {
  memoryKiB: 65_536,
  iterations: 3,
  parallelism: 1,
};

/** Floor (OWASP Argon2id minimum) and ceiling (stops a hostile vault file from exhausting memory). */
export const KDF_LIMITS = {
  memoryKiB: { min: 19_456, max: 262_144 },
  iterations: { min: 2, max: 10 },
  parallelism: { min: 1, max: 1 },
} as const;

export interface KdfHeader {
  algorithm: 'argon2id';
  params: KdfParams;
  /** base64, 16 random bytes */
  salt: string;
}

/** What gets stored on disk / sent to a sync server. Contains no secrets. */
export interface VaultEnvelope {
  version: 1;
  kdf: KdfHeader;
  /** base64, 12 random bytes, unique per encryption */
  nonce: string;
  /** base64, AES-256-GCM ciphertext + 16-byte tag */
  ciphertext: string;
}

/** Thrown for ANY authentication failure. Deliberately vague: wrong password and tampering look identical. */
export class VaultDecryptError extends Error {
  constructor() {
    super('Could not unlock vault: wrong master password or corrupted data.');
    this.name = 'VaultDecryptError';
  }
}

export class InvalidKdfParamsError extends Error {
  constructor(detail: string) {
    super(`Invalid KDF parameters: ${detail}`);
    this.name = 'InvalidKdfParamsError';
  }
}
