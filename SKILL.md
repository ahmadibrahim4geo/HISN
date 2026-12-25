---
name: hisn
description: >-
  حِصْن | HISN (Hardening, Identity, Security & Network-aware Licensing — منظومة
  تحصين البرمجيات وتأمينها وإدارة تراخيصها). Use when the user asks to add
  hardware-locked offline licensing or activation to desktop apps or plugins
  (.NET 10/8/net48, AutoCAD/Civil 3D/ArcMap, Python, Node/Electron), build an
  owner License Manager and encrypted key vault, audit a codebase for security
  vulnerabilities and licensing defects before protection, enforce clean/safe
  coding without dead/random code (even without licensing), or design online/hybrid
  account-based or key-based licensing.
  تُستخدم لحماية وترخيص البرمجيات أوفلاين وأونلاين (بمفتاح أو بالحساب)، وبناء أداة
  التفعيل وخزنة المفاتيح، وفحص أمان الكود وكشف الثغرات ومنع الكود الميت والعشوائي.
  Do NOT use for unrelated UI styling, pure CSS/layout tweaks, general feature
  copywriting, or tasks that have no security, code-hygiene, or licensing scope.
license: MIT
compatibility: >-
  Model- and agent-agnostic (Agent Skills / AGENTS.md open standard). Works with
  Claude Code (Anthropic), OpenAI Codex, Gemini / Antigravity, OpenCode, Cursor,
  GitHub Copilot, Windsurf, Cline/Roo, or any LLM via SKILL.md / AGENTS.md.
---

# حِصْن | HISN — Hardening, Identity, Security & Network-aware Licensing
**منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها**

- **H — Hardening:** تحصين البرمجيات.
- **I — Identity:** التحقق من هوية الجهاز والمستخدم.
- **S — Security:** الأمن البرمجي وفحص الثغرات.
- **N — Network-aware Licensing:** إدارة التراخيص والتفعيل مع الاتصال بالإنترنت أو بدونه.

## 1. Unified Operating Flow (Mandatory Gate 0 + Track Router)

Every HISN request — regardless of which AI model or coding agent executes it — follows **one unified, model-agnostic discipline** with **zero unverified claims**. Use your host environment's native file and terminal tools (never assume proprietary tool names); if shell execution is unavailable in your environment, explicitly report unexecuted checks as `NOT RUN`.

```text
User Request
  └─> [Gate 0: Pre-Protection Security & Clean Code Check]  (ALWAYS runs first)
        ├─ BLOCK (Critical high-confidence / leaked key / fail-open) -> Fix first!
        └─ GO / Mode S -> Route to exact track:
             ├─ Mode S: Secure & Clean Code ONLY (NO licensing/HWID added)
             ├─ Mode B: Standalone Security & Protection Audit (Read-only, --out-dir outside target)
             ├─ Mode A/C/D: Offline Hardware-Locked Licensing + Mandatory Owner Activation Package
             └─ Mode E: Online / Hybrid Licensing (Key OR Account Sign-In via OAuth2+PKCE) [Design-Ready O1..O6]
  └─> [DoneProof Gate] (Observed test evidence + release leak scan -> Handoff)
```

### Honest Implementation Status (Mandatory Disclosure)
- **Implemented & Verified in v1.2.0:**
  - **v1.0 Core:** Contracts (`schemas/`), 34-rule catalog (`rules/hisn_rules.v1.json`), Golden Cross-Language Vectors (`test-vectors/`), Multi-target `.NET` (`net48` via `RSACng`, `net8.0-windows`, `net10.0-windows`) library + `.NET 10` Owner CLI Issuer, PowerShell Vault & Release Leak Scripts, and `install.ps1` multi-agent installer.
  - **v1.1 Cross-Stack & Full Auditor:** Production `Node.js/Electron` (`node:crypto`, zero deps) and `Python` licensing templates verified against golden `test-vectors/`, WPF `.NET 10` bilingual Owner GUI (`Hisn.LicenseManager.Gui`), and full `scripts/hisn_audit.py` (`SEC-01..05`, `APP-01..11` incl. passive OSV SCA, `CLEAN-01..06`, `HISN-A01..A11`, `--baseline`, SARIF 2.1.0, Canary zero-leak tests).
  - **v1.2 Content Protection:** `HisnContentCrypto.cs` (`AES-256-GCM` + `AAD` path-binding + unique 96-bit nonces + `MemoryStream` decryption, with native `AesGcm` on `.NET 8/10` and Windows CNG `bcrypt.dll` P/Invoke on `.NET Framework 4.8`).
  - **HISN Online O1 (Contracts & Vectors):** 7 Online/Hybrid JSON schemas (`HISN-KEYCERT-V1`, `HISN-LEASE-V1`, `HISN-REV-V1`, `HISN-DENY-V1`, `HISN-API-ERROR-V1`, `schemaVersion: 2` Hybrid payload), Online Threat Model in `THREAT_MODEL.md`, `scripts/hisn_online_ref.py`, and cross-language `test-vectors/online_v1_vectors.json` verified across **Python, Node.js, and .NET** (`Key Purpose Pinning`, `HISN-POP-V1`, `HISN-DENY-V1`, `VerificationPending`, `RevocationRollback`).
- **Planned / Design-Ready (Do NOT claim pre-built runtime code yet):**
  - `HISN Online O2–O6`: ASP.NET Core `License API` runtime server, PostgreSQL migrations, OAuth2+PKCE web endpoints, Admin Web Panel, Payment Webhooks, and Floating Seat server — design-ready for architecture & auditing only until `O2–O3` are built.

---

## 2. Mode Routing & Execution Rules

### Mode S — Secure & Clean Code Engineering (No Licensing Requested)
Use when the user wants safe, clean programming without dead/random code and does **NOT** want licensing or activation:
1. Run `SEC-01..05`, `APP-01..11`, and `CLEAN-01..06` from [rules/hisn_rules.v1.json](./rules/hisn_rules.v1.json).
2. Mark all `HISN-A*` licensing rules as **`N/A (Mode S)`** — NEVER inject HWID, license files, or `LicenseManager`.
3. Follow the **`Check -> Execution Directives -> Surgical Fix -> Re-Check`** loop:
   - Delete dead/unreachable/commented-out code (`CLEAN-01`) and duplicate shadow modules (`CLEAN-02`).
   - Replace empty `catch {}` / `except: pass` (`CLEAN-03`) with explicit fail-closed handling.
   - Remove scratch/debug backdoors from `src/` (`CLEAN-04`), enforce `using`/`with` + timeouts (`CLEAN-05`), prune unused dependencies (`CLEAN-06`).
   - Re-run checks + build/tests and report observed `DoneProof`.

### Mode B / Gate 0 — Pre-Protection Security & Readiness Audit
1. **100% Read-Only & Outside Output:** Never modify the target repo during audit, never execute target code/MSBuild in default passive mode, and write reports to `--out-dir` **outside** the target directory.
2. **Anti-Oracle Secret Redaction:** NEVER print raw private keys, passwords, or secrets to stdout, Markdown, JSON, or SARIF. High-entropy secrets get an ephemeral per-run HMAC tag only; low-entropy secrets get `REDACTED (type, length)` only.
3. **No False Green (`NOT_ASSESSED`):** Require explicit `--release-dir` (overriding `bin/` exclusions); if omitted, mark `SEC-05 = NOT_ASSESSED`. If SCA did not run, mark `productRisk = NOT_ASSESSED` (forbids `GO`).
4. **Dual-Axis Decision:** Compute `protectionGate` + `productRisk` → `overallDecision = max(protectionGate, mappedRiskGate)`. Any `PENDING` manual item blocks `GO`; `low-confidence` findings never auto-`BLOCK` without human review.
5. **Bypass Path Audit:** Inventory all protected vs. always-allowed commands and verify guards live in **Core/Application services**, not just UI buttons.

### Mode A / C / D — Offline Hardware-Locked Software Protection
1. **Gate 0 First:** Run Pre-Protection Audit; resolve any `BLOCK` findings before integrating licensing.
2. **Present Reviewable Plan:** Confirm productId, publisher, target frameworks, protected vs. always-allowed operations (keeping user's own project files readable/exportable even if expired!), HWID policy (`anchored_v1` default or `strict`), and vault path outside `src/` and Git.
3. **Non-Negotiable Engineering Invariants:**
   - **Signature:** `RSA-PSS-SHA256` (`MGF1-SHA256`, **`saltLength = 32` mandatory**), 2048-bit default (4096 optional). On `.NET Framework 4.8`, MUST use **`RSACng`** (never `RSACryptoServiceProvider`).
   - **Closed Dual-Form Envelope:** JSON `HISN-LIC-V1` and compact paste `HISN1.RP256.<kid>.<payloadB64>.<sig>` share ONE parser, ONE verifier, and ONE signing input `UTF8("HISN-LIC-V1|" + alg + "|" + kid + "|" + payloadB64)`. Unpadded Base64Url only. `kid` = first 16 hex of `SHA-256(SPKI DER)`.
   - **HWID v1:** 4 OEM-filtered signals (`a: SMBIOS/BaseBoard`, `b: MachineGuid`, `c: CPU`, `d: Primary OS Disk`), domain-separated SHA-256 hashes only (raw signals never leave RAM/device), `anchored_v1` default (`>=3` signals required at issuance) or `strict` (all 4).
   - **Fail-Closed & Caching:** Verify RSA once on startup/file-change into immutable `VerifiedLicense`; invoke lightweight `ValidateNow()` (checks `notBeforeUtc = issuedAtUtc - 15m`, `expiresAtUtc`, `Dual-Store ClockGuard`, `features`) at every protected service gate.
   - **Secure-by-Default Build:** `HisnBuildType` defaults to **`ClientProtected`** (never Debug/Release). `OwnerUnprotected` blocked in CI/Release unless explicitly authorized. Missing `public_key.pem` fails compilation.
   - **Mandatory Owner Activation Package (ALWAYS built & isolated for offline software):**
     1. `<Product>.LicenseManager` (no casual "Generate New Key" button in daily UI)
     2. Adjacent encrypted `<Product>_LicenseVault\` (`private_key.hisnvault` via DPAPI or `AES-256-GCM + PBKDF2-SHA256 >= 600,000`, `public_key.pem`, `key_meta.json`)
     3. Operational attachments: `GeneratedLicenses/`, `ActivationMessages/` (AR/EN with `HISN1...`), `generated_licenses.csv`, `README_DO_NOT_SHARE.txt`
     4. Verified zero leakage into client release via `scripts/Test-HisnClientRelease.ps1`.

### Mode E — Online & Hybrid Licensing (`O1` Contracts Verified | `O2..O6` Design-Ready)
- State honestly that `O1` contracts and cross-language golden vectors are verified in `v1.2.0`, while `O2..O6` runtime server/web components are design-ready and not yet built.
- Supports **both** Activation Keys (25-char Crockford Base32, stored with versioned `HMAC-SHA256` pepper) **and** **Account-Based Sign-In** (`OAuth 2.0 + PKCE` in system browser or Device Flow — never embedded WebView password prompts!).
- Hybrid (`schemaVersion: 2`) enters **`VerificationPending`** (never locks out perpetual customers offline!) and uses `offline_root` + `HISN-KEYCERT-V1` + `Key Purpose Pinning` so a compromised server can never mint permanent `HISN-LIC-V1` licenses.

---

## 3. Mandatory `DoneProof` Gate (Before Saying "Done")

Never claim a protection or audit task is complete without observed command output proving:
1. Positive activation (JSON file + wrapped `HISN1` compact paste code) + `ClientProtected` blocks protected ops before activation while allowing `HISN-REQ-V1` copy and help/about.
2. **All 14 mandatory negative tests** pass (missing file, malformed JSON, tampered payload `notes`, `alg`/`kid` swap, missing public key, wrong `productId`, `machineMismatch`/quorum break, `Expired`, `NotYetValid`, clock rollback, single-store deletion, copied license on another PC, **`saltLength != 32`**, replayed `HISN-UNLOCK-V1` nonce).
3. Release leak scan (`Test-HisnClientRelease.ps1` / `hisn_audit.py --release-dir`) passes with zero leaks, matching `kid`, and zero raw secrets printed.

---

## 4. Progressive Reference Map (Read Only What You Need)

| Topic | Reference File |
|---|---|
| Honest Threat Model & Key Compromise Playbook | [THREAT_MODEL.md](./THREAT_MODEL.md) |
| Security Invariants & Anti-Oracle Policy | [SECURITY.md](./SECURITY.md) |
| Single Source of Truth Rules (`34` rules) | [rules/hisn_rules.v1.json](./rules/hisn_rules.v1.json) |
| RSA-PSS-SHA256 (`RSACng` net48), Envelope & Compact Codes | [references/01-cryptography-and-envelope.md](./references/01-cryptography-and-envelope.md) |
| `HISN-HWID-V1`, OEM Filtering & `anchored_v1`/`strict` | [references/02-hardware-identity.md](./references/02-hardware-identity.md) |
| Encrypted Vault (`HISN-VAULT-V1`) & Owner Package | [references/03-vault-and-key-lifecycle.md](./references/03-vault-and-key-lifecycle.md) |
| Fail-Closed Verification, `Dual-Store ClockGuard` & Unlock | [references/04-enforcement-and-clock-guard.md](./references/04-enforcement-and-clock-guard.md) |
| Content Encryption Profile & Key Hierarchy (v1.2) | [references/05-content-encryption-profile.md](./references/05-content-encryption-profile.md) |
| Dual-Build (`ClientProtected` Default), ROM0 & Authenticode | [references/06-dual-build-and-release-rom0.md](./references/06-dual-build-and-release-rom0.md) |
| Activation UX, Bilingual AR/EN (RTL) & Online Account Flow | [references/07-activation-ux-and-i18n.md](./references/07-activation-ux-and-i18n.md) |
| Audit Checklist, Mode S Clean Code & Anti-Patterns | [references/08-audit-checklist-and-anti-patterns.md](./references/08-audit-checklist-and-anti-patterns.md) |
| Sanitized Reference Projects Evidence | [docs/evidence/reference_projects_audit_summary.md](./docs/evidence/reference_projects_audit_summary.md) |
