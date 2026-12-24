# Strongbox Threat Model (v0.1)

Scope of v1: a **desktop-browser** web app. Local-first encrypted vault. Chrome extension (autofill), sync backend and Android come in later milestones and will extend this document before they are built.

## 1. Assets
- Vault contents: passwords, usernames, URLs, notes
- The master password and every key derived from it
- Vault metadata (the list of sites you have accounts on is itself sensitive)

## 2. Adversaries
| ID | Adversary | Example |
|----|-----------|---------|
| A1 | Thief with a **locked** device | Stolen laptop, copied browser profile |
| A2 | Attacker who obtains the encrypted vault or a server database | Sync-server breach, leaked backup |
| A3 | Malicious page or injected script (XSS) | Script running inside the app while it is unlocked |
| A4 | Phishing site impersonating a real login | Fake Gmail page asking for autofill |
| A5 | Supply-chain attacker | Poisoned npm package or build tool |
| A6 | Curious or malicious server operator | Us, or whoever hosts the backend |

## 3. Out of scope for v1 (stated honestly)
- Malware with admin rights already running on the device (keyloggers, memory scrapers)
- A weak master password. We can measure it and warn, not fix it.
- Nation-state targeting and physical coercion
- Side-channel attacks on the browser or CPU

## 4. Security requirements, and the evidence for each

| # | Requirement | Defends | Evidence | Status |
|---|-------------|---------|----------|--------|
| R1 | Zero-knowledge: only ciphertext ever leaves the device | A2, A6 | Envelope holds no plaintext (`session.test.ts`) | M1 done; server in M4 |
| R2 | Slow key derivation: Argon2id, 64 MiB, 3 passes by default | A1, A2 | Params enforced with floor and ceiling (`session.test.ts`) | Done |
| R3 | Authenticated encryption: AES-256-GCM, fresh 12-byte nonce per save | A2 | Tamper, truncation and nonce tests; nonce uniqueness test | Done |
| R4 | Header bound to ciphertext (AAD): KDF params, salt, version cannot be edited | A2 | Edited-params and edited-salt tests | Done |
| R5 | No error oracle: wrong password and tampering fail identically | A1, A2 | Identical-message test | Done |
| R6 | Separate keys for encryption and server login (HKDF, distinct labels) | A2, A6 | Auth-key determinism and separation tests | Done |
| R7 | Keys are non-extractable `CryptoKey`s; no key bytes on any object | A3 | Spy test on `deriveKey`, object-shape test | Done |
| R8 | Hostile vault files cannot force huge KDF memory | A2 | 4 GB-memory envelope rejected before any derivation | Done |
| R9 | Unicode-normalized master password (NFKC) | usability | Composed vs decomposed test | Done |
| R10 | Unbiased password generation (rejection sampling, CSPRNG) | A1 | Uniformity and class-coverage tests | Done |
| R11 | Strict CSP on production builds, no inline scripts | A3, A5 | Verified in built `index.html` | Done (verify headers when hosted) |
| R12 | Pinned dependencies, lockfile, `ignore-scripts`, CI audit | A5 | `.npmrc`, `ci.yml` | Done |
| R13 | Auto-lock on idle and tab hide; clipboard auto-clear | A1, A3 | | Milestone 3 |
| R14 | Autofill only on exact origin match | A4 | | Milestone 5 |

## 5. Known limits we cannot hide
- **Non-extractable keys stop theft, not use.** An XSS attacker cannot copy the key, but while the vault is unlocked a script in the page could still call decrypt. That is why CSP (R11) and a tiny dependency list (R12) matter as much as the cryptography.
- **JavaScript cannot guarantee memory wiping.** `lock()` drops all key references and we zero the byte buffers we control, but the garbage collector and engine may keep copies. Hence the out-of-scope entry for memory scrapers.
- **Recovery:** a forgotten master password means a lost vault. A printable recovery key is a candidate for a later milestone.
- **Plaintext imports:** Google's password export is an unencrypted CSV. The importer (M3) must warn the user and prompt them to delete the file.
- **Argon2id comes from `hash-wasm`.** We rely on that library's correctness. A known-answer test against RFC 9106 vectors is a planned addition; the library's `associatedData` option, needed for the official vector, was not available in the version used.

## 6. Open questions
- Rate limiting and account-lockout design for the sync backend (M4)
- How the extension proves origin to the vault without exposing it to web pages (M5)
- Passkey support design (M6)
