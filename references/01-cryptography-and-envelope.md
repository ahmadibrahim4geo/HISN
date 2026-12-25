# 01 — Cryptography & Closed Signed Envelopes (`HISN-LIC-V1`)

## 1. Unified V1 Signature Algorithm
- **Algorithm:** `RSA-PSS-SHA256` (`alg = "RSAPSS-SHA256"`, compact code `RP256`)
- **Hash & MGF:** `SHA-256` + `MGF1-SHA256`
- **Salt Length:** **`32` bytes MANDATORY** across all platforms (never `MAX_LENGTH`!).
  - `.NET 8 / 10`: `RSA.Create()` + `HashAlgorithmName.SHA256` + `RSASignaturePadding.Pss` (uses 32-byte salt natively).
  - `.NET Framework 4.8`: **`RSACng`** (NEVER `RSACryptoServiceProvider`, which does NOT support PSS!) + strict ASN.1 DER SPKI parser (`HisnCrypto.cs`).
  - `Python (cryptography)`: `padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)`.
  - `Node.js (node:crypto)`: `padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32`.
- **Key Size:** 2048-bit default (~342 Base64Url signature chars), 4096-bit optional (~683 chars).
- **Ed25519:** Deferred to `v1.1` as an optional profile (not built into .NET 10 BCL).

## 2. Encoding & `kid` Rules
- All binary fields use **unpadded Base64Url** (`A-Z`, `a-z`, `0-9`, `-`, `_`; `=` is rejected!).
- Compact paste strings strip all whitespace (`\r`, `\n`, spaces, tabs) before parsing so WhatsApp/email line breaks never break activation.
- **`kid`:** First 16 lowercase hex chars of `SHA-256(SubjectPublicKeyInfo DER)`.
- **Algorithm Confusion Guard:** Verifier pins `(kid -> publicKey, alg)` at build time and rejects any unknown `kid`, revoked `kid`, or unpinned `alg`.

## 3. Closed Formats & Canonical Signing Inputs
1. **License Envelope (`HISN-LIC-V1`):**
   - JSON file: `{"format":"HISN-LIC-V1","alg":"RSAPSS-SHA256","kid":"<16hex>","payloadB64":"...","signature":"..."}`
   - Compact paste: `HISN1.RP256.<kid>.<payloadB64>.<signature>`
   - **Single signing input:** `UTF8("HISN-LIC-V1|" + alg + "|" + kid + "|" + payloadB64)`
   - Signing `payloadB64` directly eliminates 100% of JSON canonicalization, key-ordering, line-ending, and `DateTime` round-trip bugs, and guarantees EVERY field (`notes`, `customer`, `notBeforeUtc`, `expiresAtUtc`, `features`, `hwidComponents`) is signed.
2. **Activation Request (`HISN-REQ-V1`):**
   - `HISNREQ1.<payloadB64>.<check8hex>` where `check8hex = SHA-256(ASCII(payloadB64))[0..8]` (copy-error detection only, NOT security).
3. **Single-Use Clock Unlock (`HISN-UNLOCK-V1`):**
   - `HISNU1.RP256.<kid>.<payloadB64>.<signature>`
   - **Signing input:** `UTF8("HISN-UNLOCK-V1|" + alg + "|" + kid + "|" + payloadB64)`
4. **Timestamp Skew Rule:** Set `notBeforeUtc = issuedAtUtc - 15 minutes` so slightly fast client clocks do not hit false `NotYetValid`.
5. **Versioning:** Unknown fields inside `schemaVersion: 1` are ignored forward-compatibly; unknown/higher `schemaVersion` (e.g., `2`) MUST fail closed.
