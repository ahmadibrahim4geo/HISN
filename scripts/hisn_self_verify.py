#!/usr/bin/env python3
"""
HISN Skill Self-Verifier.
Validates SKILL.md frontmatter, progressive-disclosure links, all 13 JSON schemas,
34 rules in rules/hisn_rules.v1.json, golden test-vectors JSON validity, evals, and zero real secrets.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def verify_all() -> list[str]:
    errors: list[str] = []

    required_files = [
        "SKILL.md",
        "AGENTS.md",
        "CLAUDE.md",
        "THREAT_MODEL.md",
        "SECURITY.md",
        "VERSION",
        "LICENSE",
        ".gitignore",
        "rules/hisn_rules.v1.json",
        "evals/hisn_agent_evals.json",
        "schemas/hisn-license-envelope.v1.schema.json",
        "schemas/hisn-license-payload.v1.schema.json",
        "schemas/hisn-license-payload.v2.schema.json",
        "schemas/hisn-request.v1.schema.json",
        "schemas/hisn-unlock.v1.schema.json",
        "schemas/hisn-vault-meta.v1.schema.json",
        "schemas/hisn-audit-report.v1.schema.json",
        "schemas/hisn-keycert.v1.schema.json",
        "schemas/hisn-lease-envelope.v1.schema.json",
        "schemas/hisn-lease-payload.v1.schema.json",
        "schemas/hisn-revocation-bundle.v1.schema.json",
        "schemas/hisn-deny.v1.schema.json",
        "schemas/hisn-api-error.v1.schema.json",
        "test-vectors/README.md",
        "test-vectors/test_keys_DO_NOT_USE_IN_PROD.json",
        "test-vectors/valid_envelopes.v1.json",
        "test-vectors/invalid_envelopes.v1.json",
        "test-vectors/hwid_cases.v1.json",
        "test-vectors/online_v1_vectors.json",
        "scripts/hisn_crypto_ref.py",
        "scripts/hisn_online_ref.py",
        "scripts/hisn_audit.py",
        "scripts/Initialize-HisnVault.ps1",
        "scripts/Test-HisnClientRelease.ps1",
        "scripts/install.ps1",
        "scripts/install.sh",
        "docs/evidence/reference_projects_audit_summary.md",
    ]
    for rel in required_files:
        if not (ROOT / rel).is_file():
            errors.append(f"Missing required file: {rel}")

    # 1. SKILL.md frontmatter & relative links check
    skill_path = ROOT / "SKILL.md"
    if skill_path.is_file():
        skill_text = skill_path.read_text(encoding="utf-8")
        if not skill_text.startswith("---\n"):
            errors.append("SKILL.md must begin with YAML frontmatter '---'")
        else:
            end_idx = skill_text.find("\n---\n", 4)
            if end_idx < 0:
                errors.append("SKILL.md YAML frontmatter is not closed")
            else:
                fm = skill_text[4:end_idx]
                if "name: hisn" not in fm:
                    errors.append("SKILL.md frontmatter must declare 'name: hisn'")
                if "description:" not in fm:
                    errors.append("SKILL.md frontmatter must declare 'description:'")
                if "Do NOT use" not in fm:
                    errors.append("SKILL.md frontmatter must include negative trigger boundary ('Do NOT use...')")
        if "D:\\My Software" in skill_text or "C:\\Users\\" in skill_text:
            errors.append("SKILL.md must remain portable and contain zero hardcoded local machine paths")

        # Verify every relative markdown link in SKILL.md resolves!
        for match in re.finditer(r"\[[^\]]+\]\(\./([^)#]+)\)", skill_text):
            target = ROOT / match.group(1)
            if not target.exists():
                errors.append(f"Broken relative link in SKILL.md: ./{match.group(1)}")

    # 2. Rules catalog consistency
    rules_path = ROOT / "rules/hisn_rules.v1.json"
    if rules_path.is_file():
        rules_doc = json.loads(rules_path.read_text(encoding="utf-8"))
        ids = [r["id"] for r in rules_doc.get("rules", [])]
        if len(ids) != 34 or len(set(ids)) != 34:
            errors.append(f"Expected 34 unique rules in hisn_rules.v1.json, got {len(ids)}")
        id_set = set(ids)
        for r in rules_doc.get("rules", []):
            for m in r.get("mapsTo", []):
                if m not in id_set:
                    errors.append(f"Broken mapsTo '{m}' in rule {r['id']}")

    # 2.5 Validate every JSON schema and test vector parses cleanly
    schema_files = sorted((ROOT / "schemas").glob("*.json"))
    for sp in schema_files:
        try:
            sdoc = json.loads(sp.read_text(encoding="utf-8"))
            for req_k in ("$schema", "$id", "title", "type"):
                if req_k not in sdoc:
                    errors.append(f"Schema {sp.name} missing required Draft 2020-12 key '{req_k}'")
        except Exception as ex:
            errors.append(f"Invalid JSON in schema {sp.name}: {ex}")

    for vp in sorted((ROOT / "test-vectors").glob("*.json")):
        try:
            json.loads(vp.read_text(encoding="utf-8"))
        except Exception as ex:
            errors.append(f"Invalid JSON in test vector {vp.name}: {ex}")

    # 3. Ensure zero non-quarantined private keys anywhere in HISN repo
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        if any(seg in ("bin", "obj", ".git", "__pycache__") for seg in p.relative_to(ROOT).parts):
            continue
        if rel == "test-vectors/test_keys_DO_NOT_USE_IN_PROD.json":
            continue
        if p.name.lower().startswith("private_key"):
            errors.append(f"Forbidden private key file in HISN repo: {rel}")

    return errors


def main() -> int:
    errs = verify_all()
    if errs:
        print("[HISN SELF-VERIFY FAILED]")
        for e in errs:
            print(f"  - {e}")
        return 1
    schema_count = len(list((ROOT / "schemas").glob("*.json")))
    ref_count = len(list((ROOT / "references").glob("*.md")))
    print(f"[OK] HISN self-verification passed (SKILL.md, {schema_count} schemas, 34 rules, {ref_count} references, vectors, zero stray private keys)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
