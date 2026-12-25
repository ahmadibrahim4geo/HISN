# HISN v1 Golden Cross-Language Test Vectors

> [!CAUTION]
> **TEST-ONLY KEYS — DO NOT USE IN PRODUCTION.**  
> The RSA-2048 key pairs in `test_keys_DO_NOT_USE_IN_PROD.json` exist **strictly** for automated cross-language interoperability testing across `.NET` (`net48` via `RSACng`, `net8.0-windows`, `net10.0-windows`), `Python`, `Node.js`, and `PowerShell`. Never embed these keys in any real application or vault.

---

## Important Note on RSA-PSS Randomness
`RSA-PSS-SHA256` (`MGF1-SHA256`, `saltLength = 32`) uses a fresh 32-byte random salt per signature. Therefore:
- Cross-language tests MUST verify **signature acceptance/rejection** of these fixed golden signatures AND round-trip signing/verification between implementations — **NOT** byte-for-byte equality of newly generated signatures.
- Deterministic byte-for-byte parity IS tested on:
  - `kid` = first 16 lowercase hex chars of `SHA-256(SubjectPublicKeyInfo DER)`
  - `HISN-HWID-V1` OEM placeholder filtering, signal normalization, and domain-separated SHA-256 hashes (`hwid_cases.v1.json`)
  - Canonical signing inputs (`HISN-LIC-V1|<alg>|<kid>|<payloadB64>`, `HISN-UNLOCK-V1|<alg>|<kid>|<payloadB64>`)
  - Activation request checksum (`HISNREQ1.<payloadB64>.<check8hex>`)

## Files
- `test_keys_DO_NOT_USE_IN_PROD.json` — Primary & wrong RSA-2048 test keypairs, SPKI DER, and `kid`.
- `valid_envelopes.v1.json` — Valid Perpetual (`anchored_v1`), TimeLimited (`anchored_v1`), Trial (`strict` + forward-compatible unknown field), `HISN-REQ-V1`, `HISN-UNLOCK-V1`, and `HISN-VAULT-V1` AES-256-GCM encrypted vault blob.
- `invalid_envelopes.v1.json` — 15 mandatory negative cases (tampered `notes`, `alg` swap, wrong key/`kid`, **`saltLength=64`**, PKCS#1 v1.5, padded Base64Url, `schemaVersion=2`, product mismatch, expired, `notBeforeUtc`, machine mismatch, `<3` HWID signals, revoked `licenseId`, revoked `kid`, `minAppVersion`, plus corrupted request checksum).
- `hwid_cases.v1.json` — 9 normalization/OEM-filter cases + 12 `anchored_v1` / `strict` hardware-change match cases.
