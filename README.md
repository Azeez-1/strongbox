# Strongbox
[![CI](https://github.com/Azeez-1/strongbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Azeez-1/strongbox/actions/workflows/ci.yml)

A zero-knowledge, local-first password manager. A learning and portfolio project in secure design, built in public milestones.

> **Status: milestone 1 (crypto core).** Do not store real passwords in this yet. It has not been independently reviewed.

## Run it

Requires Node.js 20 or newer.

```bash
npm install
npm test        # 34 tests across the crypto, generator and vault modules
npm run dev     # placeholder UI until milestone 3
```

Other scripts: `npm run typecheck`, `npm run build`, `npm run audit:prod`.

## Design in one paragraph

Your master password goes through **Argon2id** to produce key material. **HKDF** splits that into two unrelated keys: one encrypts the vault with **AES-256-GCM**, the other is reserved for authenticating to a sync server, which will only ever see ciphertext. The vault header (salt, KDF settings, version) is authenticated alongside the ciphertext, so tampering with any of it is detected. Read [`THREAT_MODEL.md`](THREAT_MODEL.md) for who we defend against and where each defense is tested.

## Layout

```
src/crypto/   Argon2id derivation, Session (seal/unseal/auth key), password generator
src/vault/    Vault data types and runtime validation
THREAT_MODEL.md
```

## Milestones

1. Crypto core and tests (this)
2. Encrypted storage in IndexedDB, export/import of encrypted backups
3. Vault UI: unlock, add/edit, generator, auto-lock, clipboard clear, Google CSV import
4. Zero-knowledge sync backend
5. Chrome extension with origin-matched autofill
6. Passkeys, external security review, public release

## Rules for contributors (including AI assistants)

- No home-made cryptography. Use Web Crypto and maintained libraries only.
- Every security requirement needs a test and a line in `THREAT_MODEL.md`.
- Keep runtime dependencies minimal and pinned.
