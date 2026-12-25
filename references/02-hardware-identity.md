# 02 — Hardware Identity Standard (`HISN-HWID-V1`)

## 1. Four Stable Hardware Signals (Never Volatile OS/User Fields)
| Slot | Signal | Windows Source | Forbidden / Excluded Signals |
|---|---|---|---|
| **`a`** | Platform / Firmware Anchor | `Win32_ComputerSystemProduct.UUID` (fallback: `Win32_BaseBoard.SerialNumber`) | `VolumeLabel` (breaks when user renames drive) |
| **`b`** | OS Installation ID | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (Linux: `/etc/machine-id`, macOS: `IOPlatformUUID`) | `OSVersion` (breaks on Windows feature updates) |
| **`c`** | CPU Signature | `Win32_Processor.ProcessorId` | `UserName` (breaks when switching Windows account) |
| **`d`** | Primary OS Disk Serial | `Win32_DiskDrive WHERE Index=0` (`SerialNumber`) | `MachineName + Domain` alone (trivially spoofed) |

All WMI queries MUST use bounded timeouts (e.g. `2s`) and never crash the app under restricted Citrix/VDI/AutoCAD permissions.

## 2. Normalization & OEM Placeholder Filtering
Before hashing any raw signal:
1. Trim and collapse internal whitespace, convert to uppercase.
2. Reject as `null` (unavailable) if empty, `< 4` alphanumeric chars, all identical characters (`00000000`, `FFFFFFFF`), or in the OEM placeholder denylist (`"Default string"`, `"To Be Filled By O.E.M."`, `"None"`, `"N/A"`, `"Unknown"`, `"00000000-0000-0000-0000-000000000000"`, `"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"`, `"03000200-0400-0500-0006-000700080009"`, etc.).

## 3. Privacy & Domain-Separated Hashing
- **Raw signals NEVER leave the client device and are NEVER written to logs or license files.**
- Per-component hash: `SHA-256(UTF8("HISN-HWID-V1|" + productId + "|" + slot + "|" + normalizedValue))` (64 lowercase hex).
- Composite `hwidHash` (display/audit only — NOT used for `anchored_v1` matching):
  `SHA-256(UTF8("HISN-HWID-V1|" + productId + "|composite|" + a + "|" + b + "|" + c + "|" + d))`
- Display code: `HISN-V1-XXXX-XXXX-XXXX-XXXX`.

## 4. Matching Policies (`anchored_v1` vs `strict`)
- **Issuance minimum:** A license MUST NOT be issued with fewer than **3** valid signals.
- **`anchored_v1` (Default — balances security with zero-friction legitimate upgrades):**
  - If `a` was present at issuance: match succeeds if `(a matches AND >=1 of b,c,d matches)` **OR** `(b AND c AND d all match — motherboard replacement)`.
  - If `a` was absent (`null`) at issuance: match requires `(b AND c AND d all match)`.
- **`strict` (Optional high-security lock):** Requires all 4 signals present at issuance AND all 4 matching (constant-time equality). Hardware swaps require documented manual re-issue.
- **VM Clone Disclosure:** Cloned VMs sharing identical virtual SMBIOS/OS/CPU/disk IDs cannot be distinguished offline; document this in `THREAT_MODEL.md` and use Online Floating Seats (`O6`) for VDI fleets.
