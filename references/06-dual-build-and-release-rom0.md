# 06 — Dual-Build (`ClientProtected` Default), Release Pipeline & ROM0

## 1. Secure-by-Default Build Flavors
**Never control licensing with `Debug` / `Release`.** Use the explicit MSBuild property `HisnBuildType`:

| Build Flavor | Define Constant | Behavior | Default? |
|---|---|---|---|
| **`ClientProtected`** | `HISN_CLIENT_PROTECTED` | Full license guard active; missing `public_key.pem` fails build | **YES (Default)** |
| **`OwnerUnprotected`** | `HISN_OWNER_UNPROTECTED` | Guard bypassed for owner internal use; **blocked in CI & Release unless `-p:AllowOwnerUnprotected=true`** | No (Explicit opt-in) |

See [templates/release/HisnDualBuild.props](../templates/release/HisnDualBuild.props).

## 2. Official Release Structure & ROM0 (Rebuild From Zero)
A single deterministic rebuild script (`RebuildAll<Product>.ps1`) regenerates all outputs from Git source (everything except the irreplaceable private signing key in the encrypted vault):

```text
publish/Releases/<Product>_<Version>/
├── 01_Client_Protected_Installer/    # Setup.exe (unique AppId, NO vault, NO LicenseManager)
├── 02_Client_Protected_Portable/     # Single-file ClientProtected EXE
├── 03_Owner_Unprotected_Installer/   # Owner-only Setup.exe (separate AppId, never shipped)
├── 04_Owner_Unprotected_Portable/    # Owner-only Portable EXE
├── 05_License_Manager/               # Owner-only CLI/GUI + adjacent <Product>_LicenseVault/
├── checksums.sha256                  # SHA-256 of every release artifact
├── release_manifest.json             # Product, version, kid, file sizes, build date
└── BUILD_REPORT.md                   # Build & automated Client Security Scan result
```

## 3. Mandatory Release Leak Gate & Authenticode Separation
1. **Before publishing ANY client artifact**, run:
   ```powershell
   .\scripts\Test-HisnClientRelease.ps1 -ReleaseDir "<client-output-dir>" -ExpectedPublicKeyPath "<vault>\public_key.pem"
   ```
   and/or `python scripts/hisn_audit.py --target <repo> --release-dir <client-output-dir> --out-dir <outside-dir>`.
2. **Authenticode Code Signing (Optional, Separate from License Signing):**
   - Authenticode (`signtool.exe` with EV/OV certificate + RFC 3161 timestamp server) establishes Windows SmartScreen & AutoCAD Trusted Publisher trust.
   - License signing (`HISN-LIC-V1`) enforces entitlement. Never reuse a code-signing certificate as a license-signing key.
3. **Single-File Windows Rule:** Always use `AppContext.BaseDirectory`, never `Assembly.Location` (empty in `PublishSingleFile=true`), and store client licenses in `%LocalAppData%\<Vendor>\<Product>\license.<ext>`.
