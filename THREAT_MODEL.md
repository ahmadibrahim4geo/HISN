# HISN Threat Model (`THREAT_MODEL.md`)

**Product:** حِصْن | HISN — Hardening, Identity, Security & Network-aware Licensing (منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها)  
**Spec Version:** v1.0 (Aligned with Master Plan v2.1, Online Plan v1.0, Pre-Protection Audit Plan v1.0)

---

## 1. Security Philosophy: Honest Defense-in-Depth

HISN is designed to raise the economic and technical cost of unauthorized software copying, casual license sharing, license tampering, and careless engineering mistakes — **without claiming impossible cryptographic guarantees on untrusted client hardware**.

Any code that executes locally on a machine controlled by an adversary with Administrator/debugger privileges can eventually be inspected or patched. HISN makes this boundary explicit so owners choose the right protection tier (Offline vs. Hybrid vs. Online/Server-Gated).

---

## 2. Trust Boundaries & Assets

| Asset | Trust Boundary | Protection Goal |
|---|---|---|
| **Owner Offline Private Key (`owner_offline`)** | Owner machine / encrypted vault (`HISN-VAULT-V1`) ONLY — never enters `src/`, Git, CI client outputs, or online servers | Confidentiality & integrity; loss invalidates re-issuing under same `kid`; leak enables unlimited forged licenses for existing binaries |
| **Client Public Key & `kid`** | Embedded at build time inside `ClientProtected` binary | Integrity (cannot sign licenses; safe to distribute) |
| **Signed License (`HISN-LIC-V1`)** | Stored in `%LocalAppData%\<Vendor>\<Product>` on client PC | Integrity & authenticity (verifiable offline; bound to product, HWID, and time window) |
| **Clock Guard Watermark** | Dual-store (app state file + Windows Registry / shadow file) | Tamper detection against casual clock rollback and single-store deletion |
| **Hardware Signals (`a,b,c,d`)** | Client RAM only — NEVER transmitted or logged raw | Privacy; only domain-separated SHA-256 component hashes leave the device |
| **Encrypted Asset Packs (v1.2)** | `data_secure/` + in-memory `MemoryStream` decryption | Prevents casual folder copying / asset scraping without activation |

---

## 3. What HISN Prevents vs. What It Cannot Prevent

### 3.1 Threats HISN Mitigates Effectively
1. **License Forgery & Field Tampering:** Modifying any character of the payload (including `notes`, `customer`, `features`, `expiresAtUtc`, `notBeforeUtc`, `alg`, or `kid`) breaks the `RSA-PSS-SHA256` (`MGF1-SHA256`, `saltLength = 32`) signature over `HISN-LIC-V1|<alg>|<kid>|<payloadB64>`.
2. **Casual Copy-Paste License Sharing Between Machines:** Bound to 4 filtered hardware signals (`HISN-HWID-V1` with `anchored_v1` or `strict`) and re-verified cryptographically on startup.
3. **Key-Generation / Key-Leak Accidents:** Mandatory encrypted vaults (`DPAPI` / `AES-256-GCM`), no casual "Generate New Key" button in daily UI, `ClientProtected` default build flavor, and automated release-leak scanning (`Test-HisnClientRelease.ps1` / `hisn_audit.py --release-dir`).
4. **Fail-Open Verification Bugs:** Missing public key, corrupt JSON, unknown `schemaVersion`, wrong `productId`, wrong `alg`, or expired time always fail closed.
5. **Casual Clock Rollback on Time-Limited Licenses:** Dual-store monotonic watermark (`lastSeenUtc`) detects wall-clock rollback beyond NTP drift tolerance (`30–60 min`) and single-store deletion.
6. **Algorithm & Purpose Confusion:** Explicit `alg` pinning per `kid`, and strict `Key Purpose Pinning` (in Online mode, a compromised server key can NEVER sign permanent `HISN-LIC-V1` licenses).

### 3.2 Structural Limits HISN Cannot Prevent (Honest Disclosure)
1. **Local Binary / Bytecode Patching:** A skilled attacker with a debugger or decompiler (`dnSpy`, `ILSpy`, Python bytecode editors, Electron `asar` unpacking) can patch a client binary to skip license checks. *Mitigation:* Code obfuscation, `Authenticode` signing, and moving high-value logic/data server-side when threat level requires it.
2. **Privileged Memory Dumping & GC Residual Copies:** `CryptographicOperations.ZeroMemory` (`.NET 8/10`) and compiler-barrier zeroing (`net48`) are **best-effort defense-in-depth** only — managed runtimes (.NET GC, Python interpreter, V8) may retain copies of buffers in memory, and an Administrator debugger can dump decrypted assets once rendered.
3. **Full Dual-Store Wipe + VM Snapshot Rollback:** Offline software cannot reliably detect if a user reverts an entire VM snapshot or wipes both clock stores simultaneously before relaunching with a rolled-back system clock.
4. **Cloned Virtual Machines:** Full VM clones that duplicate SMBIOS UUID, OS `MachineGuid`, virtual CPU signature, and virtual disk serial will share the same `HISN-HWID-V1` hashes. Products sold into VDI/VM fleets must account for this commercially or adopt Online Floating Seats (`O6`).
5. **Offline Revocation:** Pure offline clients that never connect to the internet cannot learn that a previously issued permanent license was refunded or leaked.

---

## 4. Private Key Compromise Incident Playbook

If `owner_offline` private key is ever exposed (e.g., committed to Git, leaked via backup, or stolen):

1. **Contain Immediately:** Remove exposed artifacts; if committed to Git, follow `git filter-repo` / BFG + force-push + invalidate forks/caches (recognizing that deletion alone does NOT revoke an exposed key).
2. **Rotate to New Key Pair (`kid_new`):** Initialize a new encrypted `HISN-VAULT-V1` on a clean owner machine with a new `kid_new`.
3. **Ship Updated Client Build:** Embed the new `public_key.pem` (`kid_new`) AND add the compromised `kid_old` to the client's embedded `revokedKids` list.
4. **Re-Issue Legitimate Customer Licenses:** Issue replacement licenses signed with `kid_new` to verified customers using the issuance audit CSV.
5. **Acknowledge Structural Remainder:** Any permanent offline licenses signed by the compromised `kid_old` will **remain valid forever on un-updated legacy client binaries** that still trust `kid_old`. Only updated binaries reject `kid_old`.

*(In Online mode `O1–O6`, server signing keys are isolated via `HISN-KEYCERT-V1` signed by `offline_root`, allowing server-key rotation and `HISN-REV-V1` revocation without compromising `owner_offline`.)*

---

## 5. Hardware Change & Virtualization Policy

- **Default Policy (`anchored_v1`):** Requires at least 3 of 4 signals `(a: SMBIOS/BaseBoard, b: MachineGuid, c: CPU, d: Primary OS Disk)` at issuance. Accepts the device if `(a + >=1 of b,c,d)` match OR `(b + c + d)` all match (motherboard swap). If `(a)` was unavailable at issuance, requires `(b + c + d)`.
- **Strict Policy (`strict`):** Requires all 4 signals to match. Recommended only when hardware swaps are rare and manual re-issue friction is acceptable.
- **OEM Placeholder Filtering:** Values such as `"Default string"`, `"To be filled by O.E.M."`, `"None"`, `"00000000-0000-0000-0000-000000000000"`, or `"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"` are rejected as unavailable rather than hashed as fake uniqueness.
- **Privacy Guarantee:** Raw hardware strings never leave the client process, are never written to disk or crash logs, and are hashed with domain separation: `SHA-256("HISN-HWID-V1|" + productId + "|" + slot + "|" + normalizedValue)`.

---

## 6. Online & Hybrid Threat Model (`HISN Online O1–O6`)

| Online Threat / Attack Vector | HISN Online Mitigation | Honest Structural Limit |
|---|---|---|
| **License Server / KMS Compromise** | `offline_root` (`owner_offline`) NEVER touches the server. Server signs leases/revocations via rotating `HISN-KEYCERT-V1` certificates with strict **Key Purpose Pinning** (`HISN-LIC-V1` forbidden). Compromised server `kid` is revoked via `HISN-REV-V1` signed by a fresh `offline_root`-certified key. | Permanently offline clients will not see a server `kid` revocation until their existing lease expires. |
| **Rogue / MITM Server or Transient API Outage (`429`/`503`)** | Clients trust cryptographic `HISN-LEASE-V1` signatures anchored to `offline_root`, never TLS alone. **Unsigned HTTP errors (`REVOKED`, `429`, `503`) NEVER revoke a client**; only signed `HISN-REV-V1` or `HISN-DENY-V1` proofs transition state to `Revoked`. Hybrid perpetual licenses enter `VerificationPending` and never lock out offline. | Does not prevent a local attacker with a debugger from patching the client binary. |
| **Lease / Revocation / PoP Replay** | Leases bind `nonce`, `productId`, `hwidComponents`, and (in Hybrid) `licenseId`. Revocations enforce monotonic `seq` (`RevocationRollback` rejected) while retaining last applied snapshot offline. `HISN-POP-V1` binds method, canonical path+query, `activationId`, `timestampUtc` (`±5m`), `nonce` (`UNIQUE(activation_id, nonce)`), and body SHA-256. | — |
| **Database Compromise (Activation Key Hashes)** | Keys have 125 bits of entropy (25-char Crockford Base32) stored as versioned `HMAC-SHA256` (`v1$`) with a KMS/Env Pepper. On DB breach, unactivated/affected keys are revoked and re-issued under `v2$`, while **active devices remain protected by their client-local `PoP` private keys**. | Cannot re-hash existing key hashes in-place because HMAC is one-way. |
| **Account Credential Phishing / Token Theft (Account-Based Activation)** | Mandatory **OAuth 2.0 Authorization Code + PKCE** in the OS system browser (`http://127.0.0.1:<port>/callback`) or **Device Authorization Grant (RFC 8628)**; embedded WebView password prompts and local password storage are strictly prohibited. | OS-level malware on the user's PC can still steal local session/PoP state. |
| **Payment Webhook Spoofing / Replay / Out-of-Order Delivery** | Raw-body HMAC/signature verification, `≤ 5 min` timestamp window, `UNIQUE(provider, event_id)`, `event_created_utc >= last_provider_event_utc` out-of-order guard, and periodic Reconciliation Jobs. | Requires provider API availability for reconciliation. |
| **Floating Seat Race Conditions & Wall-Clock Tampering** | Server uses atomic row/advisory locks (`SELECT ... FOR UPDATE`) in PostgreSQL; client measures short-lived seat lease duration with a monotonic `Stopwatch` + `serverTimeOffset` rather than wall-clock time. | Network partition causes seat expiry after heartbeat timeout by design. |
