import { describe, expect, it } from 'vitest';
import { emptyVault, parseVaultData } from './types';

const item = {
  id: 'a',
  title: 'Example',
  username: 'me',
  password: 'secret',
  url: 'https://example.com',
  notes: '',
  createdAt: 1,
  updatedAt: 1,
};

describe('parseVaultData', () => {
  it('accepts a valid vault', () => {
    expect(parseVaultData({ schemaVersion: 1, items: [item] }).items).toHaveLength(1);
    expect(parseVaultData(emptyVault()).items).toEqual([]);
  });

  it('rejects wrong shapes', () => {
    expect(() => parseVaultData(null)).toThrow();
    expect(() => parseVaultData({ schemaVersion: 2, items: [] })).toThrow();
    expect(() => parseVaultData({ schemaVersion: 1, items: 'nope' })).toThrow();
    expect(() => parseVaultData({ schemaVersion: 1, items: [{ ...item, password: 5 }] })).toThrow();
    expect(() =>
      parseVaultData({ schemaVersion: 1, items: [{ ...item, createdAt: 'x' }] }),
    ).toThrow();
  });
});
