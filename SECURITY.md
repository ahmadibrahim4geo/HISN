# HISN Security Policy (`SECURITY.md`)

**Product:** حِصْن | HISN — Hardening, Identity, Security & Network-aware Licensing (منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها)  
**Version:** 1.2.0

---

## 1. Core Security Invariants

Every agent, script, template, and generated artifact under HISN MUST uphold these non-negotiable invariants:

1. **Zero Plaintext Private Keys:** Private signing keys MUST NEVER be stored in plaintext (`private_key.pem`, `private_key.xml`), disguised Base64 (`private_key.enc` containing raw Base64 XML), inside `src/`, inside Git, or inside client release folders.
2. **Fail-Closed Everywhere:** Missing public keys, malformed JSON, unknown `schemaVersion`, unsupported `alg`, unrecognized `kid`, expired timestamps, or clock tampering MUST always result in denial.
3. **Secure-by-Default Builds:** `ClientProtected` is always the default build type. `OwnerUnprotected` requires explicit opt-in and is blocked by default in CI and release-publish pipelines.
4. **Anti-Oracle Secret Redaction:** Audit tools and agent outputs MUST NEVER print raw discovered secrets, private keys, passwords, or tokens to stdout, terminal logs, Markdown reports, JSON reports, or SARIF files:
   - High-entropy secrets: ephemeral per-run `HMAC-SHA256` tag (key discarded after run) for intra-report deduplication only.
   - Low-entropy secrets (passwords, PINs, short static strings): NO hash fingerprint — output `REDACTED (type=<kind>, length=<n>)` only.
5. **100% Read-Only Static Auditing:** Static audit runs MUST NEVER execute target project code or invoke `MSBuild`/`restore` in passive mode, and MUST write audit reports outside the target repository (`--out-dir`).
6. **Test-Only Key Quarantine:** Keys inside `test-vectors/test_keys_DO_NOT_USE_IN_PROD.json` are intentionally public test fixtures for cross-language interoperability and MUST NEVER be embedded in any production build.

---

## 2. Key & Vault Hygiene Rules

- Store production vaults (`<Product>_LicenseVault\`) outside source repositories, protected with Windows DPAPI (`CurrentUser`) or `AES-256-GCM` with `PBKDF2-SHA256 >= 600,000` iterations (`HISN-VAULT-V1`).
- Back up the encrypted vault immediately after initialization to at least two offline locations (e.g., encrypted USB drive + password manager) and test restoration before shipping v1.0 to customers.
- Never place a casual "Generate New Key Pair" button in daily License Manager GUIs; key initialization/rotation is an explicit emergency CLI operation with `-Force` and automatic archival of any prior vault.

---

## 3. Reporting Security Vulnerabilities

If you discover a cryptographic, protocol, schema, or template vulnerability in HISN itself:

- Do NOT open a public issue containing exploit details or real keys.
- Document the affected component, version (`VERSION`), reproduction steps (using synthetic/test keys only), and expected vs. observed behavior.
- Report privately to the maintainer (`Ahmad Ibrahim`) for coordinated triage, regression test addition in `tests/`, and patched release.
