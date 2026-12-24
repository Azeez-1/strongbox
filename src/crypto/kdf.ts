import { argon2id } from 'hash-wasm';
import { type Bytes, utf8Encode } from './encoding';
import { InvalidKdfParamsError, KDF_LIMITS, type KdfParams } from './types';

export function validateKdfParams(params: KdfParams): void {
  for (const key of ['memoryKiB', 'iterations', 'parallelism'] as const) {
    const value = params[key];
    const { min, max } = KDF_LIMITS[key];
    if (!Number.isInteger(value) || value < min || value > max) {
      throw new InvalidKdfParamsError(`${key} must be an integer between ${min} and ${max}`);
    }
  }
}

/**
 * Master password -> 32 bytes of key material via Argon2id.
 * The password is NFKC-normalized so the same visible password always
 * produces the same key regardless of how the keyboard/OS encoded it.
 */
export async function deriveKeyMaterial(
  password: string,
  salt: Bytes,
  params: KdfParams,
): Promise<Bytes> {
  validateKdfParams(params);
  const passwordBytes = utf8Encode(password.normalize('NFKC'));
  try {
    const raw = await argon2id({
      password: passwordBytes,
      salt,
      parallelism: params.parallelism,
      iterations: params.iterations,
      memorySize: params.memoryKiB,
      hashLength: 32,
      outputType: 'binary',
    });
    const material = new Uint8Array(raw); // copy into a plain ArrayBuffer
    raw.fill(0);
    return material;
  } finally {
    passwordBytes.fill(0);
  }
}
