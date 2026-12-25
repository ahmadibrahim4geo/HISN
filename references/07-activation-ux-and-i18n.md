# 07 — Activation UX, Bilingual AR/EN (RTL) & Online Account Sign-In

## 1. Offline Activation User Journey (Zero-Friction, Bilingual AR/EN)
- **Before Activation (`ClientProtected`):**
  - App launches cleanly without crashing.
  - Navigation, Settings, Language toggle (`EN` / `AR` with proper `FlowDirection="RightToLeft"`), Help/About, and **opening/exporting the user's own existing project files** remain accessible.
  - Protected core commands display a clear localized dialog guiding the user to the License page (see [templates/release/ActivationStrings.ar-en.json](../templates/release/ActivationStrings.ar-en.json)).
- **License Page Required Controls (Always Enabled):**
  1. Clear status badge (`Activated` / `Not Activated` / `Expired` / `Clock Tampered` / `Owner Unprotected`).
  2. Device display code (`HISN-V1-XXXX-XXXX-XXXX-XXXX`) + **Copy Device Request Code** (`HISNREQ1.<payloadB64>.<check>`).
  3. **Import License File** (`.<ext>` JSON envelope) AND **Paste Activation Code** (`HISN1.RP256.<kid>.<payloadB64>.<sig>` — tolerates WhatsApp/email line breaks).
  4. **Apply Clock Unlock Code** (`HISNU1.RP256...` — shown when `ClockTampered`).
  5. License details card (Customer, License ID, Type, Expiry Date, Active Features).

## 2. Online Activation UX (`HISN Online v1.0 — Design-Ready O1..O6`)
When a product opts into `Mode E (Online / Hybrid)`, support **two first-class activation flows** producing the exact same signed `HISN-LEASE-V1` + `HISN-POP-V1` device key:
1. **Account-Based Sign-In (No Activation Code Needed):**
   - Click **Sign In to Activate / تسجيل الدخول للتفعيل** → opens the **OS system browser** using **OAuth 2.0 Authorization Code + PKCE (RFC 7636)** with `http://127.0.0.1:<ephemeral_port>/callback`, or **Device Authorization Grant (RFC 8628)** on restricted AutoCAD/Citrix machines.
   - **Security Rule:** NEVER embed a WebView to collect passwords and NEVER store the user's password in the desktop client.
   - Fetch entitlements (`GET /v1/me/entitlements`), select plan if multiple, activate via `POST /v1/activations`, and let users self-release dead devices from their web account.
2. **Key-Based Activation:**
   - Enter 25-char Crockford Base32 key (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`) → `POST /v1/activations` → receive `HISN-LEASE-V1`.
- **Hybrid Continuity:** Hybrid perpetual customers enter `VerificationPending` (not `Expired` lockout!) if offline beyond `30+30` days.
