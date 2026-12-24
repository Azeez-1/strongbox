import { describe, expect, it } from 'vitest';
import { DEFAULT_GENERATOR_OPTIONS, generatePassword, randomInt } from './generator';

describe('randomInt', () => {
  it('stays within range', () => {
    for (let i = 0; i < 1000; i++) {
      const n = randomInt(7);
      expect(n).toBeGreaterThanOrEqual(0);
      expect(n).toBeLessThan(7);
    }
  });

  it('is roughly uniform (no modulo bias)', () => {
    const buckets = new Array<number>(10).fill(0);
    for (let i = 0; i < 20_000; i++) buckets[randomInt(10)]!++;
    // Expected 2000 per bucket, sigma ~42. +/-300 is about 7 sigma.
    for (const count of buckets) expect(Math.abs(count - 2000)).toBeLessThan(300);
  });

  it('rejects invalid bounds', () => {
    expect(() => randomInt(0)).toThrow(RangeError);
    expect(() => randomInt(1.5)).toThrow(RangeError);
  });
});

describe('generatePassword', () => {
  it('honours the requested length', () => {
    expect(generatePassword({ ...DEFAULT_GENERATOR_OPTIONS, length: 32 })).toHaveLength(32);
  });

  it('includes every selected character class', () => {
    for (let i = 0; i < 200; i++) {
      const pw = generatePassword({ ...DEFAULT_GENERATOR_OPTIONS, length: 8 });
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/);
      expect(pw).toMatch(/[^a-zA-Z0-9]/);
    }
  });

  it('only uses selected classes', () => {
    const pw = generatePassword({
      length: 40,
      lower: false,
      upper: false,
      digits: true,
      symbols: false,
    });
    expect(pw).toMatch(/^[0-9]{40}$/);
  });

  it('does not repeat itself', () => {
    const seen = new Set(Array.from({ length: 500 }, () => generatePassword()));
    expect(seen.size).toBe(500);
  });

  it('validates its inputs', () => {
    expect(() => generatePassword({ ...DEFAULT_GENERATOR_OPTIONS, length: 4 })).toThrow();
    expect(() => generatePassword({ ...DEFAULT_GENERATOR_OPTIONS, length: 500 })).toThrow();
    expect(() =>
      generatePassword({ length: 20, lower: false, upper: false, digits: false, symbols: false }),
    ).toThrow();
  });
});
