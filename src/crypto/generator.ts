const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?',
} as const;

export interface GeneratorOptions {
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
}

export const DEFAULT_GENERATOR_OPTIONS: GeneratorOptions = {
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
};

/** Uniform random integer in [0, max). Rejection sampling avoids modulo bias. */
export function randomInt(max: number): number {
  if (!Number.isInteger(max) || max < 1 || max > 0x1_0000_0000) {
    throw new RangeError('max must be an integer between 1 and 2^32');
  }
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    const x = buf[0]!;
    if (x < limit) return x % max;
  }
}

function pick(chars: string): string {
  return chars.charAt(randomInt(chars.length));
}

export function generatePassword(options: GeneratorOptions = DEFAULT_GENERATOR_OPTIONS): string {
  const selected = (Object.keys(SETS) as (keyof typeof SETS)[]).filter((k) => options[k]);
  if (selected.length === 0) throw new Error('Select at least one character type');
  if (!Number.isInteger(options.length) || options.length < 8 || options.length > 128) {
    throw new RangeError('Length must be an integer between 8 and 128');
  }

  const pool = selected.map((k) => SETS[k]).join('');
  // Guarantee one character from every selected class, fill the rest from the pool...
  const chars = selected.map((k) => pick(SETS[k]));
  while (chars.length < options.length) chars.push(pick(pool));

  // ...then Fisher-Yates shuffle so the guaranteed ones aren't always first.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join('');
}
