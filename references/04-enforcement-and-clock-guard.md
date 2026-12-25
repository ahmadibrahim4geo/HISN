# 04 — Enforcement, Service-Layer Guards & Dual-Store Clock Guard

## 1. Fail-Closed Verification Pipeline (`HisnVerifier`)
1. **Verify Once on Startup / File Change:** Parse JSON or `HISN1.RP256.<kid>.<payloadB64>.<sig>` → check `format`, `alg`, `kid`, `revokedKids` → verify `RSA-PSS-SHA256` (`saltLength = 32`) → check `schemaVersion == 1`, `productId`, `revokedLicenseIds`, `hwidVersion == "v1"`, `HisnHwid.Match(...)`, `issuedAtUtc`, `notBeforeUtc`, `expiresAtUtc`, `minAppVersion`, `maxAppMajorVersion`, `features` → produce immutable **`VerifiedLicense`**.
2. **Fast Runtime Gate (`ValidateNow()`):** Called before every protected operation without re-running RSA: checks `notBeforeUtc`, `expiresAtUtc`, `Dual-Store ClockGuard`, and required `feature`.
3. **Zero Backdoors:** Public key is injected at build time into a `sealed` verifier with no runtime setter (`SetPublicKey` and `SetTestState` are strictly forbidden in `ClientProtected`).

## 2. Service-Layer Guarding (Bypass Path Prevention)
- Place `HisnFeatureGuard.EnsureAllowed("Feature")` inside **Core/Application services** — NEVER rely solely on disabling a WPF button or ribbon icon!
- Verify keyboard shortcuts, context menus, AutoCAD `[CommandMethod]` commands, and CLI subcommands cannot bypass the service gate.
- **Always-Allowed Operations (Never Blocked):** App launch, navigation, language switch (AR/EN), Help/About, Copy `HISN-REQ-V1` code, Import/Paste license, Apply `HISN-UNLOCK-V1`, and **opening/exporting the customer's own existing project files**.

## 3. Dual-Store Monotonic Clock Guard (`HisnClockGuard`)
- **Scope:** Active for `TimeLimited` and `Trial` licenses only. **Perpetual licenses (`expiresAtUtc == null`) are explicitly exempted.**
- **Dual Storage:** Persists DPAPI-protected `{ LicenseId, LastSeenUnixSeconds, ConsumedUnlockNonces }` in two independent stores (e.g., `%LocalAppData%\<Vendor>\<Product>\.hisn_clock` + `HKCU\Software\<Vendor>\<Product>\HisnClockState`).
- **Concurrency:** Synchronized across multiple app/AutoCAD instances using a named `Mutex` (`Local\HISN_CLK_<hash16>`) and atomic `temp + File.Replace` writes.
- **Tamper Detection (Fail-Closed):**
  - If `nowUtc + driftTolerance (30–60 min) < maxSeenUtc` → **`ClockTampered`**.
  - If one store exists while the other was deleted or corrupted → **`ClockTampered`**.
- **Single-Use Recovery (`HISN-UNLOCK-V1`):** Customer sends a fresh `HISN-REQ-V1` (with `nonce`); owner issues `HISNU1.RP256.<kid>.<payloadB64>.<sig>`; client verifies signature + `licenseId` + HWID + `nonce`, resets both stores, and permanently records `nonce` in `ConsumedUnlockNonces` so replays are rejected.
- **Honest Limit:** Wiping both stores simultaneously or restoring a full VM snapshot cannot be reliably detected offline (`THREAT_MODEL.md`).
