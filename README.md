# حِصْن | HISN — Hardening, Identity, Security & Network-aware Licensing
**منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها (v1.2.0)**

- **H — Hardening:** Software hardening & tamper-resistant build/content protection (تحصين البرمجيات).
- **I — Identity:** Privacy-preserving device & user identity verification (`HISN-HWID-V1`, `OAuth2 + PKCE`) (التحقق من هوية الجهاز والمستخدم).
- **S — Security:** Pre-protection security auditing, secret redaction, and clean/safe coding (`Mode S` / `Gate 0`) (الأمن البرمجي وفحص الثغرات).
- **N — Network-aware Licensing:** Offline hardware-locked, Hybrid, and Online licensing & activation (إدارة التراخيص والتفعيل مع الاتصال بالإنترنت أو بدونه).

`HISN` is a **model- and agent-agnostic** engineering skill following the open **Agent Skills (`SKILL.md`)** and **`AGENTS.md`** standards. It works identically across **any AI model or coding agent**:
- **Coding Agents & IDEs:** Anthropic **Claude Code** (`CLAUDE.md` / `~/.claude/skills`), OpenAI **Codex** (`AGENTS.md` / `~/.codex/skills`), **Universal Standard** (`~/.agents/skills`), Google **Antigravity / Gemini CLI**, **OpenCode**, **Cursor**, **GitHub Copilot**, **Windsurf**, **Cline / Roo Code / Aider**, or any custom agent directory.
- **Any Web or Local LLM:** ChatGPT, Claude.ai, Gemini, DeepSeek, Qwen, Llama, Mistral, etc. — simply attach or paste [SKILL.md](./SKILL.md) (and relevant files from [references/](./references/)) as system/project instructions.

Covers **Hardware-Locked Offline Licensing**, **Secure & Clean Code Engineering (`Mode S`)**, **Pre-Protection Security Auditing (`Gate 0`)**, **AES-256-GCM Content Protection (`v1.2`)**, and **Online/Hybrid Licensing (`O1` contracts verified; `O2..O6` design-ready)**.

---

## Core Capabilities (v1.2.0)
- **Mandatory Gate 0 (`Pre-Protection Security Audit`):** 100% read-only audit (`scripts/hisn_audit.py`) loading all `34` rules from [rules/hisn_rules.v1.json](./rules/hisn_rules.v1.json), with anti-oracle secret redaction, `--release-dir` ASCII+UTF-16LE scanning, `--git-history`, passive OSV SCA (incl. `*.deps.json`), `--baseline` semantic diffing, SARIF 2.1.0 export, explicit `NOT_ASSESSED` tracking, and dual-axis gate (`protectionGate + productRisk -> overallDecision`).
- **Mode S (`Secure & Clean Code Only`):** Enforce safe coding and eliminate dead/random/duplicate code (`CLEAN-01..06`, `APP-01..11`, `SEC-01..05`) via `Check -> Execution Directives -> Surgical Fix -> Re-Check` **without adding any licensing**.
- **Offline Hardware-Locked Licensing & Content Protection (`Mode A/C/D`):**
  - Unified `RSA-PSS-SHA256` (`MGF1-SHA256`, **`saltLength = 32`**) with **zero external crypto dependencies** across `.NET 10 LTS`, `.NET 8`, `.NET Framework 4.8` (via **`RSACng`**), `Node.js / Electron` (`node:crypto`), and `Python 3.10+` (`cryptography`).
  - Closed dual-form signed envelope (`HISN-LIC-V1` JSON + `HISN1.RP256.<kid>.<payloadB64>.<sig>` compact paste code), `HISN-REQ-V1`, and single-use `HISN-UNLOCK-V1`.
  - 4-signal OEM-filtered `HISN-HWID-V1` (`anchored_v1` default / `strict`), `Dual-Store Monotonic Clock Guard`, `ClientProtected` secure-by-default MSBuild props, `HisnContentCrypto` (`AES-256-GCM` + path-bound `AAD` + Windows CNG `bcrypt.dll` on `net48`), and **Mandatory Owner Activation Package** (CLI + WPF GUI + encrypted `HISN-VAULT-V1` + `GeneratedLicenses/` + `ActivationMessages/` + `generated_licenses.csv` + `README_DO_NOT_SHARE.txt`).
- **Online & Hybrid Architecture (`Mode E — O1 Verified, O2..O6 Design-Ready`):** 7 Online/Hybrid JSON schemas (`HISN-KEYCERT-V1`, `HISN-LEASE-V1`, `HISN-REV-V1`, `HISN-DENY-V1`, `HISN-API-ERROR-V1`, `schemaVersion: 2`), `HISN-POP-V1`, Online Threat Model, and cross-language golden vectors verified across Python, Node.js, and .NET — documented in [HISN_ONLINE_PLAN_AR_v1.1.md](./HISN_ONLINE_PLAN_AR_v1.1.md).

## Quick Verification
```powershell
# 1. Self-verify skill structure, links, 13 schemas, and 34 rules
python scripts/hisn_self_verify.py

# 2. Run Python vector, template, Online O1, audit canary/SARIF, and governance tests
python -m unittest discover -s tests -p "test_*.py" -v

# 3. Run Node.js Offline & Online O1 cross-language golden interop tests
node tests/test_node_interop.mjs
node tests/test_online_o1_node_interop.mjs

# 4. Run .NET 10 and .NET Framework 4.8 (RSACng + CNG AES-GCM + Online O1) interop tests
dotnet build tests/dotnet_interop/Hisn.DotNetInterop.csproj -c Release
.\tests\dotnet_interop\bin\Release\net10.0-windows\Hisn.DotNetInterop.exe test-vectors
.\tests\dotnet_interop\bin\Release\net48\Hisn.DotNetInterop.exe test-vectors
```

## Universal Installation (Any AI Model / Coding Agent)

### Windows (PowerShell)
```powershell
# Auto-detect all installed AI agents on this machine (dry-run first)
.\scripts\install.ps1 -Targets auto -DryRun

# Install to all detected agents (Claude Code, Codex, ~/.agents, Gemini, OpenCode, Cursor, Copilot, Windsurf)
.\scripts\install.ps1 -Targets auto -Mode Copy

# Or specify exact targets / all known targets / any custom agent directory
.\scripts\install.ps1 -Targets claude,codex,agents,gemini,opencode,cursor -Mode Copy
.\scripts\install.ps1 -Targets all -Mode Copy
.\scripts\install.ps1 -CustomPath "C:\path\to\any-agent\skills\hisn" -Mode Copy
```

### macOS / Linux / WSL (Bash)
```bash
# Auto-detect all installed AI agents (dry-run first)
./scripts/install.sh --targets auto --dry-run

# Install to specific agents, all known agents, or any custom path
./scripts/install.sh --targets claude,codex,agents,gemini,opencode,cursor --mode copy
./scripts/install.sh --targets all --mode copy
./scripts/install.sh --custom-path "$HOME/.my-agent/skills/hisn" --mode copy
```

### Repo-Level Auto-Discovery & Generic LLMs
- **OpenAI Codex / OpenCode / Cursor / Copilot / Windsurf:** automatically discover [AGENTS.md](./AGENTS.md) and [SKILL.md](./SKILL.md).
- **Anthropic Claude Code:** automatically discovers [CLAUDE.md](./CLAUDE.md) and `~/.claude/skills/hisn/SKILL.md`.
- **Any Chat/API/Local Model (without a skills folder):** provide [SKILL.md](./SKILL.md) as system/project context and reference [rules/hisn_rules.v1.json](./rules/hisn_rules.v1.json) + [references/](./references/) on demand.
