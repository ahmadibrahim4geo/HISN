# AGENTS.md — Universal AI Agent Instructions for حِصْن | HISN
**Hardening, Identity, Security & Network-aware Licensing** — *منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها*

> **Model- & Agent-Agnostic Entrypoint:** This file follows the open `AGENTS.md` / Agent Skills standard so **any AI model or coding agent** (OpenAI Codex, Anthropic Claude Code, Google Gemini / Antigravity, OpenCode, Cursor, GitHub Copilot, Windsurf, Cline, Roo Code, Aider, or any custom/local LLM) can execute HISN with identical security discipline.

## Primary Operating Contract (Single Source of Truth)
Read and follow [SKILL.md](./SKILL.md) as the authoritative operating protocol for all tasks involving:
- Hardware-locked offline software protection & licensing (`Mode A / C / D`)
- Pre-protection security, secret, dependency, and release auditing (`Gate 0 / Mode B`)
- Secure & clean code engineering without licensing (`Mode S`)
- Online / Hybrid licensing architecture & `O1` contracts (`Mode E`)

## Non-Negotiable Rules for Every Model / Agent
1. **Do NOT assume proprietary tool names:** Use whatever standard file-read, file-edit, and shell/terminal capabilities your host environment provides. If shell execution is unavailable in your environment, state clearly which checks are `NOT RUN` instead of claiming they passed.
2. **Never invent or fabricate test results (`DoneProof`):** Run the verification commands in [README.md](./README.md) (`python scripts/hisn_self_verify.py`, `python -m unittest discover -s tests -v`, `node tests/test_node_interop.mjs`, `dotnet build` / `Hisn.DotNetInterop`) and report observed outputs honestly.
3. **Never leak secrets:** Follow the anti-oracle redaction rules in [SECURITY.md](./SECURITY.md) and never commit or print private keys, vault passwords, or tokens.
4. **Read references progressively:** Load only the relevant files under [references/](./references/) and [rules/hisn_rules.v1.json](./rules/hisn_rules.v1.json) to conserve context across all LLM context windows.
5. **Respect `Mode S` boundaries:** When the user asks only for secure/clean code auditing or refactoring without licensing, mark all `HISN-A*` rules `N/A` and never inject licensing or HWID code.
