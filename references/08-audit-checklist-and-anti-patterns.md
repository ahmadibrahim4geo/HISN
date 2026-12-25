# 08 — Pre-Protection Audit Checklist, Mode S Clean Code & Anti-Patterns

The single authoritative catalog of all 34 rules lives in [rules/hisn_rules.v1.json](../rules/hisn_rules.v1.json).

## 1. Mandatory Audit Rules (Never Violate)
1. **100% Read-Only & Outside Output:** Never modify target files during audit; write reports strictly outside the target repo (`--out-dir`).
2. **Zero Target Code Execution in Default Passive Mode:** Do NOT run `MSBuild`/`dotnet restore`/`npm audit` in default passive mode.
3. **Anti-Oracle Secret Redaction:** Never print raw secrets anywhere. High-entropy secrets get an ephemeral per-run `HMAC-SHA256` tag; low-entropy secrets get `REDACTED (type, length)` only.
4. **No False Green (`NOT_ASSESSED`):**
   - Pass explicit `--release-dir` (which overrides `bin/` exclusions for `bin/Release/.../publish` and AutoCAD bundles); if omitted, `SEC-05 = NOT_ASSESSED`.
   - If SCA (`APP-01`) did not run, `productRisk = NOT_ASSESSED` and `overallDecision` CANNOT be `GO` (except under explicit `--scope protection-only` or `--scope secure-code-only`).
5. **Dual-Axis Decision Table (`overallDecision = max(protectionGate, mappedRiskGate)`):**
   - `productRisk`: `Critical (high confidence)` → `BLOCK`; `High` / `Critical (low confidence)` / `NOT_ASSESSED` → `FIX-FIRST`; `Medium` / `Low` / `None` → `GO`.
   - Any `PENDING` item in `manualReviewChecklist` blocks `GO`.
   - Low-confidence heuristic matches NEVER auto-`BLOCK` without human confirmation.
   - CI Exit Codes: `0` = `GO` only (`--allow-fix-first` optional on dev branches); `1` = `BLOCK` or `FIX-FIRST`; `2` = tool/config error.

## 2. Mode S — Secure & Clean Code Engineering (No Licensing Requested)
When the user asks for clean, safe programming without licensing (`--scope secure-code-only`):
- Evaluate `SEC-01..05`, `APP-01..11`, and **`CLEAN-01..06`**; mark all `HISN-A*` rules **`N/A (Mode S)`**.
- Enforce the **`Check -> Execution Directives -> Surgical Fix -> Re-Check`** loop:
  - `CLEAN-01`: Remove dead/unreachable/commented-out code.
  - `CLEAN-02`: Consolidate duplicate/shadow modules into one source of truth.
  - `CLEAN-03`: Replace silent empty `catch {}` / `except: pass` with explicit fail-closed or logged handling.
  - `CLEAN-04`: Purge debug/scratch leftovers and test backdoors from `src/`.
  - `CLEAN-05`: Enforce `using`/`with`, timeouts, and atomic writes.
  - `CLEAN-06`: Remove unused dependencies and speculative abstractions.

## 3. Anti-Pattern Quick Lookup (Lessons from Reference Projects)
| Anti-Pattern | Rule(s) | HISN Standard Fix |
|---|---|---|
| Plaintext `private_key.pem`/`.xml` in `src/` or Base64 `private_key.enc` | `SEC-01`, `SEC-02`, `HISN-A01` | Encrypted `HISN-VAULT-V1` (DPAPI / AES-256-GCM PBKDF2-600k) outside Git |
| `Load()` trusts XOR state without RSA/HWID/expiry re-verify; fail-open on empty key | `HISN-A02`, `APP-06` | `HisnVerifier` Fail-Closed + immutable `VerifiedLicense` + `ValidateNow()` |
| `MachineName+Domain` or volatile `VolumeLabel`/`OSVersion`/`UserName` | `HISN-A03` | `HISN-HWID-V1` (4 OEM-filtered signals + `anchored_v1` / `strict`) |
| `RSACryptoServiceProvider` PKCS1, `AppendLine`, `IndexOf` JSON parser, unsigned `Notes` | `HISN-A04`, `HISN-A05` | `RSACng` (`net48`) / `RSA.Create()` (`RSA-PSS-SHA256`, `saltLength=32`) + `HISN-LIC-V1` |
| `SetTestState()` / `SetPublicKey()` / 3 duplicate licensing folders | `HISN-A07`, `CLEAN-02`, `CLEAN-04` | Single sealed licensing module; test doubles strictly in `tests/` |
| `OwnerUnprotected` as default build flavor | `HISN-A08` | `HisnBuildType` defaults to `ClientProtected`; `OwnerUnprotected` blocked in CI/Release |
| `Path.GetFullPath(p).StartsWith(baseDir)` without trailing separator | `APP-03` | Append `Path.DirectorySeparatorChar` or validate `Path.GetRelativePath` |
| Blanket `*.pem` or `*.enc` in `.gitignore` | `SEC-04` | Add `!public_key.pem` allowlist and block `private_key.enc` specifically |
