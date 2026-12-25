# 03 — Encrypted Vault (`HISN-VAULT-V1`) & Mandatory Owner Activation Package

## 1. Mandatory Owner Activation Package (Every Offline Software Build)
Whenever HISN protects an offline software product, the build MUST produce an isolated owner-only folder (e.g., `05_License_Manager/` or `03_License_Manager/`) that is **NEVER shipped to clients** and **NEVER committed to Git**:

```text
05_License_Manager/
├── <Product>.LicenseManager.exe            # Owner-only CLI/GUI issuer (NO casual "Regenerate Key" button)
└── <Product>_LicenseVault/
    ├── private_key.hisnvault               # REAL encryption: DPAPI or HISNVLT1 AES-256-GCM (PBKDF2 >= 600,000)
    ├── public_key.pem                      # Matching SPKI PEM injected into ClientProtected build
    ├── key_meta.json                       # Conforms to schemas/hisn-vault-meta.v1.schema.json (includes kid)
    ├── generated_licenses.csv              # Append-only issuance audit log
    ├── GeneratedLicenses/                  # Issued .<ext> license files
    ├── ActivationMessages/                 # Ready-to-send bilingual AR/EN activation texts with HISN1 paste codes
    └── README_DO_NOT_SHARE.txt             # Owner safety & backup instructions
```

## 2. Vault Encryption Format (`HISN-VAULT-V1`)
- **Forbidden:** Plaintext `private_key.pem`, `private_key.xml`, Base64-disguised `private_key.enc`, or static XOR.
- **Mode 1 (`dpapi_current_user`):** Windows `ProtectedData.Protect(privPem, UTF8("HISN-VAULT-V1|" + productId), DataProtectionScope.CurrentUser)`.
- **Mode 2 (`aes256gcm_pbkdf2` — portable & backups):**
  - Binary layout: `magic("HISNVLT1", 8B) || iterations_u32_be(4B, >=600000) || salt(16B) || nonce(12B) || ciphertext || gcmTag(16B)`
  - `AAD = magic || iterations_u32_be || salt` (first 28 bytes authenticated!)
  - KDF: `PBKDF2-HMAC-SHA256`, 32-byte AES-256 key, `>= 600,000` iterations.
- Zero plaintext key byte buffers immediately after use (`HisnCrypto.ZeroMemory`) while acknowledging managed-runtime GC limits in `THREAT_MODEL.md`.

## 3. Fixed Vault & Key Lifecycle Rules
1. **No Auto-Keygen During Client Builds:** If the vault is missing, `ClientProtected` builds MUST fail closed.
2. **No Daily "Generate New Key" UI Button:** Key initialization/rotation is an explicit emergency script (`scripts/Initialize-HisnVault.ps1 -Force`) that archives any prior vault and prints a strong incompatibility warning.
3. **Backup Immediately:** Export an `aes256gcm_pbkdf2` backup to two offline locations (encrypted USB + password manager) and test restoration before shipping v1.0.
4. **Compromise Recovery:** Rotate to `kid_new`, embed `kid_old` in `revokedKids` in updated client builds, and re-issue legitimate licenses from `generated_licenses.csv` (see `THREAT_MODEL.md` Section 4).
