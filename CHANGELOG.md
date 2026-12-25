# Changelog

## [1.2.0] - 2026-12-25
### Added
- **v1.2 Content Protection:** `HisnContentCrypto.cs` (`AES-256-GCM` with fresh 96-bit nonces, `AAD = productId|schemaVersion|normalizedLogicalPath` preventing file swapping, in-memory `MemoryStream` decryption, and native Windows CNG `bcrypt.dll` P/Invoke on `.NET Framework 4.8`), verified on both `.NET 10` and `.NET Framework 4.8`.
- **HISN Online O1 (Contracts, Threat Model & Golden Vectors):** Added 7 Online/Hybrid schemas (`HISN-KEYCERT-V1`, `HISN-LEASE-V1`, `HISN-REV-V1`, `HISN-DENY-V1`, `HISN-API-ERROR-V1`, `schemaVersion: 2` Hybrid payload), Online Threat Model section in `THREAT_MODEL.md`, `scripts/hisn_online_ref.py`, and `test-vectors/online_v1_vectors.json` verified across Python, Node.js, and `.NET`.
- **Universal Any-Model / Any-Agent Compatibility:** Added open-standard [AGENTS.md](./AGENTS.md) and [CLAUDE.md](./CLAUDE.md) entrypoints, cross-platform `scripts/install.sh` (macOS/Linux/WSL), and expanded `scripts/install.ps1` (`auto`, `all`, `agents`, `claude`, `codex`, `gemini`, `gemini-cli`, `opencode`, `cursor`, `copilot`, `windsurf`, and `-CustomPath`).
### Security & Hardening
- Enforced `HISN-A03` (`>= 3` valid HWID signals; `4` for `strict`) at issuance in both `Hisn.LicenseManager.Cli` and `Hisn.LicenseManager.Gui`; added `HISN-UNLOCK-V1`, CSV header creation, and full AR/EN toggle to WPF GUI; fixed `HisnCustomerInfo` null serialization for strict `hisn-license-payload.v1.schema.json` conformance.
- Hardened `Initialize-HisnVault.ps1` (`--password-stdin`, never passing secrets on process command line) and `Test-HisnClientRelease.ps1` (active `kid` verification against client release + `UTF-16LE` binary scan).
- Hardened `HisnFeatureGuard` (thread-safe `lock` + `revokedKids`/`revokedLicenseIds`), `HisnClockGuard` (removed empty `catch {}` + write throttling), `HisnVerifier` (`int.TryParse`, `_revokedKids` + `try/catch` in unlock), and `HisnDualBuild.props` (optional build-time `HisnExpectedKid` verification).
- Completed Python & Node template parity (`HISN-UNLOCK-V1`, `HISN-REQ-V1`, `HisnFeatureGuard`, `features` validation) and upgraded `scripts/hisn_audit.py` (loads `rules/hisn_rules.v1.json`, blocks `High` suppressions by default, `--git-history`, `*.deps.json` SCA, `UTF-16LE` release scanning, 8 owner questions, `APP-03/04/07/11` & `HISN-A04` detectors).

## [1.1.0] - 2026-12-25
### Added
- **Cross-Stack Templates:** Production `templates/node-electron/hisn_licensing.mjs` (zero external deps, verified on Node.js v26.7.0) and `templates/python/hisn_licensing.py` verified against golden `test-vectors/`.
- **Owner WPF GUI:** Bilingual EN/AR `templates/dotnet-multi/Hisn.LicenseManager.Gui` (`net10.0-windows`, no casual key-gen button) and `templates/release/HisnInstaller.iss`.
- **Full Pre-Protection Auditor (`A2-full + A3`):** Upgraded `scripts/hisn_audit.py` with `APP-01..11` (incl. passive offline OSV SCA via `rules/osv_snapshot.v1.json`), `CLEAN-01..06`, `HISN-A01..A11`, `--baseline` semantic diffing, SARIF 2.1.0 export, and Canary zero-leakage tests across JSON/MD/SARIF.

## [1.0.0] - 2026-12-25
### Added
- **v1.0 — أ (Contracts):** `.gitignore` (with `!public_key.pem` allowlist), `VERSION`, `LICENSE`, `THREAT_MODEL.md`, `SECURITY.md`, 6 Draft 2020-12 JSON schemas in `schemas/`, 34-rule catalog `rules/hisn_rules.v1.json`, and initial behavioral evaluations `evals/hisn_agent_evals.json`.
- **v1.0 — ب (Vectors):** `scripts/hisn_crypto_ref.py` reference engine (`RSA-PSS-SHA256`, `MGF1-SHA256`, `saltLength=32`), golden `test-vectors/` (licenses, 15 invalid envelopes, 9 OEM + 12 HWID policy cases, `HISN-REQ-V1`, `HISN-UNLOCK-V1`, `HISN-VAULT-V1`), and `tests/test_crypto_and_vectors.py`.
- **v1.0 — ج (.NET):** Multi-target `templates/dotnet-multi/Hisn.Licensing` (`net48` via `RSACng`, `net8.0-windows`, `net10.0-windows`), `.NET 10` owner CLI issuer `Hisn.LicenseManager.Cli`, `HisnDualBuild.props` (`ClientProtected` default), bilingual AR/EN activation strings, `Initialize-HisnVault.ps1`, `Test-HisnClientRelease.ps1`, and `tests/dotnet_interop` verified on both `.NET 10` and `.NET Framework 4.8`.
- **v1.0 — د (Skill & Core Audit):** `SKILL.md` (Gate 0 + Mode S + Mode B + Mode A/C/D + honest Mode E), 8 progressive references (`references/01..08`), sanitized reference project evidence (`docs/evidence/`), `scripts/hisn_audit.py` (`A2-lite` SEC-01..05 + `--release-dir` + Canary anti-oracle redaction), `scripts/hisn_self_verify.py`, `scripts/install.ps1`, `.github/workflows/ci.yml`, and full test suite.
