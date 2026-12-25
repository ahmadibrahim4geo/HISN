# 05 — Content Encryption Profile & Key Hierarchy (Implemented in v1.2.0)

> [!NOTE]
> **Implementation Status:** Implemented and verified in [HisnContentCrypto.cs](../templates/dotnet-multi/Hisn.Licensing/HisnContentCrypto.cs) across `.NET 10` (`AesGcm`) and `.NET Framework 4.8` (Windows CNG `bcrypt.dll` P/Invoke).

## 1. Key Hierarchy Tiers
1. **Tier 1 — Universal Encrypted Asset Package (e.g., Atlas map packs):**
   - A single encrypted `data_secure/` bundle ships with every installer.
   - Each asset is encrypted independently using **`AES-256-GCM`** with:
     - **Unique 96-bit CSPRNG nonce per file** (NEVER reuse a nonce under the same key!)
     - **128-bit authentication tag**
     - **`AAD = UTF8(productId + "|" + schemaVersion + "|" + normalizedLogicalPath)`** — binds every ciphertext to its logical path so swapping two encrypted files fails GCM authentication immediately!
   - Decryption occurs strictly in memory (`MemoryStream` — zero plaintext files in `%TEMP%`) and is gated behind `HisnVerifier.ValidateNow()` (checking signature, HWID, and expiry!).
   - **Honest Limit:** Because the client decrypts locally, a skilled adversary with Administrator privileges and a debugger can eventually extract the universal DEK or dump decrypted images from memory (`THREAT_MODEL.md`).
2. **Tier 2 — Per-License Wrapped Content Key (High-Value Content):**
   - Master DEK is wrapped per customer inside the signed license or encrypted to a device-derived KEK so no static key decrypts content without a valid license.

## 2. `.NET Framework 4.8` Note
- `.NET 8 / 10` provide `System.Security.Cryptography.AesGcm` natively.
- `.NET Framework 4.8` does **NOT** include `AesGcm` or `CryptographicOperations.ZeroMemory`; `v1.2` uses Windows CNG (`bcrypt.dll` `BCryptEncrypt`/`BCryptDecrypt` with `BCRYPT_CHAIN_MODE_GCM`) via P/Invoke plus compiler-barrier zeroing (`MethodImplOptions.NoInlining | NoOptimization`).
- Memory zeroization in managed runtimes (.NET GC, Python) is always documented as best-effort defense-in-depth, never an absolute guarantee against memory dumps.
