export interface VaultItem {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  createdAt: number;
  updatedAt: number;
}

export interface VaultData {
  schemaVersion: 1;
  items: VaultItem[];
}

export const emptyVault = (): VaultData => ({ schemaVersion: 1, items: [] });

const STRING_FIELDS = ['id', 'title', 'username', 'password', 'url', 'notes'] as const;

/** Validates decrypted data before the app trusts its shape. */
export function parseVaultData(input: unknown): VaultData {
  if (typeof input !== 'object' || input === null) throw new Error('Vault data is not an object');
  const obj = input as Record<string, unknown>;
  if (obj.schemaVersion !== 1) throw new Error('Unsupported vault schema version');
  if (!Array.isArray(obj.items)) throw new Error('Vault items must be an array');

  const items = obj.items.map((raw, index): VaultItem => {
    if (typeof raw !== 'object' || raw === null) throw new Error(`Item ${index} is not an object`);
    const item = raw as Record<string, unknown>;
    for (const field of STRING_FIELDS) {
      if (typeof item[field] !== 'string') throw new Error(`Item ${index}: ${field} must be a string`);
    }
    if (typeof item.createdAt !== 'number' || typeof item.updatedAt !== 'number') {
      throw new Error(`Item ${index}: timestamps must be numbers`);
    }
    return item as unknown as VaultItem;
  });
  return { schemaVersion: 1, items };
}
