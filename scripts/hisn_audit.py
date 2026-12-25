#!/usr/bin/env python3
"""
HISN Pre-Protection Security, Clean Code & Release Auditor (v1.1 A2-full + A3).

Features:
- 100% Read-Only on --target (never executes target code/MSBuild in default passive mode; zero network)
- Writes JSON / Markdown / SARIF 2.1.0 strictly to --out-dir OUTSIDE --target
- Evaluates:
  * SEC-01..05 (plaintext keys, recursive Base64/Hex depth-3 decode, anti-oracle hardcoded secrets,
    .gitignore with !public_key.pem, explicit --release-dir binary/EmbeddedResource scan)
  * APP-01..11 (passive SCA via local OSV snapshot, unsafe deserializers, path traversal/XXE,
    command/SQL injection, TLS bypass, weak crypto, Assembly.Location, HTTP auto-update,
    Electron unsafe webPreferences, release PDB/dev-config hygiene)
  * CLEAN-01..06 (empty catch {}/except:pass, debug/test backdoors in src/, duplicate shadow modules)
  * HISN-A01..A11 (RSACryptoServiceProvider, SetTestState/SetPublicKey, OwnerUnprotected default,
    volatile HWID fields VolumeLabel/OSVersion/UserName, IndexOf JSON parsing)
- Supports --baseline <prev.json> diffing via stable semantic findingId
- Supports --scope full | protection-only | secure-code-only (Mode S marks HISN-A* N/A)
- Dual-axis decision (protectionGate + productRisk -> overallDecision) bound to CI exit codes (0/1/2)
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from typing import Any

TOOL_VERSION = "1.2.0"
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_BINARY_BYTES = 50 * 1024 * 1024
DEFAULT_RULES_PATH = pathlib.Path(__file__).resolve().parent.parent / "rules" / "hisn_rules.v1.json"
DEFAULT_OSV_PATH = pathlib.Path(__file__).resolve().parent.parent / "rules" / "osv_snapshot.v1.json"


def _load_rules_catalog(rules_path: pathlib.Path = DEFAULT_RULES_PATH) -> tuple[str, dict[str, dict[str, Any]], set[str]]:
    if not rules_path.is_file():
        return "1.0.0", {}, {"SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05"}
    doc = json.loads(rules_path.read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in doc.get("rules", []) if isinstance(r, dict) and "id" in r}
    high_or_crit = {rid for rid, r in by_id.items() if r.get("severity") in ("Critical", "High")}
    return str(doc.get("rulesetVersion", "1.0.0")), by_id, high_or_crit


RULESET_VERSION, RULES_CATALOG, HIGH_OR_CRITICAL_RULES = _load_rules_catalog()

EXCLUDED_DIRS = frozenset({
    "bin", "obj", ".git", ".venv", "venv", "node_modules", "packages", "testresults",
    "__pycache__", ".vs", ".idea", "publish", "dist", "out"
})

PRIVATE_KEY_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
)

FORBIDDEN_RELEASE_PATTERNS = (
    "private_key",
    ".hisnvault",
    "_licensevault",
    "key_meta.json",
    "licensemanager",
    "ownertool",
    "contentencryptor",
    ".pfx",
    ".p12",
    ".snk",
    "appsettings.development.json",
)

SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(appsecret|client_?secret|api_?key|db_?password|connectionstring|pfx_?password|signing_?password|webhook_?secret)\b\s*[:=]\s*["']([^"'\r\n]{6,})["']"""
)
BYTE_ARRAY_SECRET_RE = re.compile(r"""(?i)\b(appsecret|secretkey|privatekey)\b\s*=\s*(\[|\{)[^\]{}]{16,}""")
XOR_KEY_RE = re.compile(r"""(?i)(simpleobfuscate|xor).{0,250}\^""", re.DOTALL)

# APP & CLEAN & HISN static regex patterns
PEM_BLOCK_RE = re.compile(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\s_-]{4,}")
XML_RSA_PRIV_RE = re.compile(r"<RSAKeyValue>\s*<Modulus>[A-Za-z0-9+/=_-]{4,}.*?<D>[A-Za-z0-9+/=_-]{4,}</D>", re.DOTALL)
UNSAFE_DESER_RE = re.compile(r"""\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer)\b|TypeNameHandling\.(All|Auto|Objects)|pickle\.loads\s*\(|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)\)""")
XXE_UNSAFE_RE = re.compile(r"""DtdProcessing\.Parse|new\s+XmlUrlResolver\s*\(\)""")
PATH_PREFIX_BYPASS_RE = re.compile(r"""Path\.GetFullPath\([^)]+\)\.StartsWith\([^,)]+(?:,\s*StringComparison\.\w+)?\)""")
TLS_BYPASS_RE = re.compile(r"""ServerCertificateCustomValidationCallback\s*=\s*[^;\n]*=>\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?""")
SHELL_INJ_RE = re.compile(r"""subprocess\.(Popen|run|call)\s*\([^)]*shell\s*=\s*True|new\s+ProcessStartInfo\([^)]*cmd\.exe""")
SQL_INJ_RE = re.compile(r"""(?i)(CommandText|ExecuteSqlRaw|cursor\.execute)\s*[=(]\s*(?:\$"|f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)""")
WEAK_CRYPTO_RE = re.compile(r"""\b(MD5\.Create|SHA1\.Create|DES\.Create|TripleDES\.Create|CipherMode\.ECB|hashlib\.md5|hashlib\.sha1)\b""")
TEMP_DECRYPT_RE = re.compile(r"""(?i)(decrypt|unprotect).{0,120}(GetTempPath|GetTempFileName|tempfile\.gettempdir)""", re.DOTALL)
ELECTRON_UNSAFE_RE = re.compile(r"""\b(nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false)\b""")
HTTP_UPDATE_RE = re.compile(r"""(?i)(autoupdat|updater|downloadupdate).{0,120}http://""")
NUGET_HTTP_FEED_RE = re.compile(r"""(?i)<add\s+[^>]*value\s*=\s*["']http://[^"']+["']""")
EMPTY_CATCH_CS_RE = re.compile(r"""catch\s*(\([^)]*\))?\s*\{\s*\}""")
EMPTY_EXCEPT_PY_RE = re.compile(r"""except(\s+Exception)?\s*:\s*\n\s*pass\b""")
TEST_BACKDOOR_RE = re.compile(r"""\bpublic\s+void\s+(SetTestState|SetPublicKey)\s*\(""")
LEGACY_RSA_CSP_RE = re.compile(r"""\bRSACryptoServiceProvider\b""")
HANDROLLED_LIC_JSON_RE = re.compile(r"""\.IndexOf\(\s*["']\\?"(signature|payload|license|hwid)""", re.IGNORECASE)
OWNER_DEFAULT_RE = re.compile(r"""(BuildType|SppBuildType)\s*=\s*["']OwnerUnprotected["']|Condition="'\$\([^)]*BuildType\)'==''">OwnerUnprotected<""")
VOLATILE_HWID_RE = re.compile(r"""\b(VolumeLabel|OSVersion\.VersionString|Environment\.UserName)\b""")
ASSEMBLY_LOC_RE = re.compile(r"""Assembly\.GetExecutingAssembly\(\)\.Location""")


def _ephemeral_hmac_tag(ephemeral_key: bytes, value: str) -> str:
    return hmac.new(ephemeral_key, value.encode("utf-8", errors="ignore"), hashlib.sha256).hexdigest()[:12]


def _make_finding_id(rule_id: str, rel_path: str, semantic_anchor: str) -> str:
    norm = f"{rule_id}|{rel_path.replace(os.sep, '/').lower()}|{semantic_anchor}".encode("utf-8")
    return hashlib.sha256(norm).hexdigest()[:24]


def _is_within(child: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _read_text_multi_encoding(path: pathlib.Path) -> str | None:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16", "utf-8", "cp1256", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _try_recursive_decode_for_private_key(raw_bytes: bytes, max_depth: int = 3) -> tuple[bool, int, str]:
    current = raw_bytes
    for depth in range(1, max_depth + 1):
        try:
            text = current.decode("ascii", errors="strict").strip()
        except UnicodeDecodeError:
            break
        compact = re.sub(r"\s+", "", text)
        decoded: bytes | None = None
        if len(compact) >= 64 and re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
            try:
                decoded = bytes.fromhex(compact)
            except ValueError:
                decoded = None
        elif len(compact) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            try:
                pad = "=" * ((4 - len(compact) % 4) % 4)
                decoded = base64.b64decode(compact.replace("-", "+").replace("_", "/") + pad, validate=False)
            except Exception:
                decoded = None
        if not decoded:
            break
        decoded_text = decoded.decode("utf-8", errors="ignore")
        if any(m in decoded_text for m in PRIVATE_KEY_MARKERS):
            return True, depth, "disguised_pem_private_key"
        if "<RSAKeyValue>" in decoded_text and "<D>" in decoded_text:
            return True, depth, "disguised_rsa_xml_private_key"
        current = decoded
    return False, 0, ""


def _parse_ver_tuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def _run_passive_sca(
    target_dir: pathlib.Path,
    osv_path: pathlib.Path,
) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    if not osv_path.is_file():
        return [], None, ["Local OSV snapshot file missing; passive SCA skipped."]
    osv = json.loads(osv_path.read_text(encoding="utf-8"))
    snap_date = osv.get("snapshotDateUtc")
    advisories = osv.get("advisories", [])
    sca_hits: list[dict[str, Any]] = []
    notes: list[str] = []

    def check_pkg(eco: str, pkg: str, ver: str, rel_file: str) -> None:
        for adv in advisories:
            if adv["ecosystem"].lower() == eco.lower() and adv["package"].lower() == pkg.lower():
                if _parse_ver_tuple(ver) < _parse_ver_tuple(adv["vulnerableBelow"]):
                    sca_hits.append({
                        "file": rel_file,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "advisoryId": adv["id"],
                        "severity": adv["severity"],
                        "summary": adv["summary"],
                        "fixedIn": adv["vulnerableBelow"],
                    })

    found_lockfile = False
    found_csproj_only = False

    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if d.lower() not in EXCLUDED_DIRS]
        cur = pathlib.Path(dirpath)
        for fn in filenames:
            fp = cur / fn
            rel = str(fp.relative_to(target_dir)).replace("\\", "/")
            low = fn.lower()
            if low == "packages.lock.json":
                found_lockfile = True
                try:
                    doc = json.loads(fp.read_text(encoding="utf-8"))
                    for _, deps in doc.get("dependencies", {}).items():
                        for pkg_name, meta in deps.items():
                            ver = meta.get("resolved") or meta.get("requested") or ""
                            if ver:
                                check_pkg("NuGet", pkg_name, ver, rel)
                except Exception:
                    pass
            elif low.endswith(".deps.json"):
                found_lockfile = True
                try:
                    doc = json.loads(fp.read_text(encoding="utf-8"))
                    for _, libs in doc.get("targets", {}).items():
                        if not isinstance(libs, dict):
                            continue
                        for lib_key in libs.keys():
                            if "/" in lib_key:
                                pkg_name, ver = lib_key.split("/", 1)
                                check_pkg("NuGet", pkg_name, ver, rel)
                except Exception:
                    pass
            elif low.endswith(".csproj"):
                found_csproj_only = True
                try:
                    tree = ET.parse(fp)
                    for elem in tree.iter():
                        if elem.tag.endswith("PackageReference"):
                            inc = elem.attrib.get("Include")
                            ver = elem.attrib.get("Version")
                            if inc and ver:
                                check_pkg("NuGet", inc, ver, rel)
                except Exception:
                    pass
            elif low.startswith("requirements") and low.endswith(".txt"):
                found_lockfile = True
                for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][A-Za-z0-9._-]*)", line)
                    if m:
                        check_pkg("PyPI", m.group(1), m.group(2), rel)
            elif low == "package-lock.json":
                found_lockfile = True
                try:
                    doc = json.loads(fp.read_text(encoding="utf-8"))
                    for pkg_key, meta in doc.get("packages", {}).items():
                        if "node_modules/" in pkg_key and isinstance(meta, dict) and meta.get("version"):
                            pkg_name = pkg_key.split("node_modules/")[-1]
                            check_pkg("npm", pkg_name, meta["version"], rel)
                except Exception:
                    pass

    if found_csproj_only and not found_lockfile:
        notes.append("Passive SCA inspected *.csproj direct references only (no packages.lock.json found; transitive dependencies are NOT visible).")
    return sca_hits, snap_date, notes


def _load_suppressions(target_dir: pathlib.Path, allow_high: bool) -> list[dict[str, Any]]:
    ignore_file = target_dir / ".hisnauditignore"
    if not ignore_file.is_file():
        return []
    try:
        entries = json.loads(ignore_file.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            return []
    except Exception:
        return []

    today = dt.date.today()
    out: list[dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        rid = str(e.get("ruleId", ""))
        path_pat = str(e.get("path", ""))
        reason = str(e.get("reason", ""))
        exp_str = str(e.get("expiresOn", ""))
        status = "active"
        try:
            if dt.date.fromisoformat(exp_str) < today:
                status = "expired"
        except ValueError:
            status = "expired"
        if rid in HIGH_OR_CRITICAL_RULES and status == "active" and not allow_high:
            status = "rejected_high_severity"
        out.append({
            "ruleId": rid,
            "path": path_pat,
            "reason": reason if len(reason) >= 5 else "missing reason",
            "expiresOn": exp_str if re.fullmatch(r"\d{4}-\d{2}-\d{2}", exp_str) else "1970-01-01",
            "status": status,
        })
    return out


def _is_suppressed(rule_id: str, rel_path: str, suppressions: list[dict[str, Any]]) -> bool:
    norm = rel_path.replace("\\", "/")
    for s in suppressions:
        if s["status"] == "active" and s["ruleId"] == rule_id and (s["path"] == norm or norm.endswith(s["path"])):
            return True
    return False


def _detect_stacks(target_dir: pathlib.Path) -> list[str]:
    stacks: set[str] = set()
    for p in target_dir.rglob("*"):
        if any(part.lower() in EXCLUDED_DIRS for part in p.relative_to(target_dir).parts):
            continue
        if p.is_file():
            suf = p.suffix.lower()
            if suf in (".csproj", ".sln", ".slnx", ".cs"):
                stacks.add("dotnet")
            elif suf == ".py" or p.name == "pyproject.toml":
                stacks.add("python")
            elif p.name == "package.json":
                stacks.add("node")
    return sorted(stacks) if stacks else ["unknown"]


def _to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    results = []
    seen_rules: dict[str, dict[str, Any]] = {}
    for f in report["findings"]:
        rid = f["ruleId"]
        if rid not in seen_rules:
            seen_rules[rid] = {"id": rid, "shortDescription": {"text": f["impact"]}}
        results.append({
            "ruleId": rid,
            "level": sev_to_level.get(f["severity"], "warning"),
            "message": {"text": f"{f['redactedEvidence']} — Directive: {f['executionDirective']}"},
            "partialFingerprints": {"hisnFindingId": f["findingId"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["filePath"]},
                    "region": {"startLine": f["lineNumber"] or 1},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "HISN Pre-Protection Auditor",
                    "version": report["toolVersion"],
                    "rules": list(seen_rules.values()),
                }
            },
            "results": results,
        }],
    }


def _read_git_fingerprint(target_dir: pathlib.Path) -> tuple[str | None, bool | None]:
    if not (target_dir / ".git").exists():
        return None, None
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(target_dir), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL, text=True, timeout=5,
        ).strip()
        dirty_out = subprocess.check_output(
            ["git", "-C", str(target_dir), "status", "--porcelain"],
            stderr=subprocess.DEVNULL, text=True, timeout=5,
        ).strip()
        return (commit or None), bool(dirty_out)
    except Exception:
        return None, None


def _scan_git_history(target_dir: pathlib.Path, max_commits: int, ephemeral_hmac_key: bytes) -> list[dict[str, Any]]:
    if not (target_dir / ".git").exists() or max_commits <= 0:
        return []
    hits: list[dict[str, Any]] = []
    try:
        out = subprocess.check_output(
            ["git", "-C", str(target_dir), "log", f"-n{max_commits}", "-p", "--no-color", "--diff-filter=AM"],
            stderr=subprocess.DEVNULL, text=True, errors="ignore", timeout=20,
        )
    except Exception:
        return hits

    cur_commit = "unknown"
    cur_file = "git-history"
    seen: set[tuple[str, str]] = set()
    for line in out.splitlines():
        if line.startswith("commit "):
            cur_commit = line.split()[1][:12]
        elif line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            body = line[1:]
            if any(m in body for m in PRIVATE_KEY_MARKERS) or ("<RSAKeyValue>" in body and "<D>" in body):
                key = (cur_commit, cur_file)
                if key not in seen:
                    seen.add(key)
                    tag = _ephemeral_hmac_tag(ephemeral_hmac_key, cur_commit + cur_file)
                    hits.append({"commit": cur_commit, "file": cur_file, "tag": tag})
    return hits


def run_audit(
    target_dir: pathlib.Path,
    out_dir: pathlib.Path,
    release_dir: pathlib.Path | None = None,
    scope: str = "full",
    sca_mode: str = "not_run",
    allow_high_suppression: bool = False,
    formats: tuple[str, ...] = ("json", "md"),
    baseline_path: pathlib.Path | None = None,
    osv_path: pathlib.Path = DEFAULT_OSV_PATH,
    git_history: bool = False,
    max_commits: int = 500,
    project_mode: str = "auto",
) -> tuple[dict[str, Any], int]:
    t0 = time.monotonic()
    target_resolved = target_dir.resolve()
    out_resolved = out_dir.resolve()

    if not target_resolved.is_dir():
        raise FileNotFoundError(f"Target directory not found: {target_resolved}")
    if _is_within(out_resolved, target_resolved):
        raise ValueError("SECURITY RULE VIOLATION: --out-dir MUST be outside --target to preserve 100% read-only auditing.")

    ephemeral_hmac_key = secrets.token_bytes(32)
    suppressions = _load_suppressions(target_resolved, allow_high_suppression)
    findings: list[dict[str, Any]] = []
    rules_not_applicable: list[dict[str, str]] = []
    rules_not_assessed: list[dict[str, str]] = []
    limitations: list[str] = ["Static scanning is read-only and never executes target MSBuild/code in passive mode."]
    skip_reasons: dict[str, int] = {}
    files_scanned = 0
    files_skipped = 0
    bytes_scanned = 0
    scanned_manifest: list[str] = []
    license_validator_dirs: set[str] = set()
    has_existing_licensing = False

    def add_finding(
        rule_id: str, layer: str, severity: str, confidence: str, maps_to: list[str],
        rel_path: str, semantic_anchor: str, line_number: int | None, redacted_evidence: str,
        impact: str, remediation_steps: list[str], execution_directive: str, verification_check: str,
    ) -> None:
        if scope == "secure-code-only" and layer == "HISN":
            return
        if _is_suppressed(rule_id, rel_path, suppressions):
            return
        cat_rule = RULES_CATALOG.get(rule_id)
        merged_maps = list(cat_rule["mapsTo"]) if (cat_rule and not maps_to) else maps_to
        findings.append({
            "findingId": _make_finding_id(rule_id, rel_path, semantic_anchor),
            "ruleId": rule_id,
            "layer": layer,
            "severity": severity,
            "confidence": confidence,
            "mapsTo": merged_maps,
            "filePath": rel_path.replace("\\", "/"),
            "semanticAnchor": semantic_anchor,
            "lineNumber": line_number,
            "redactedEvidence": redacted_evidence,
            "impact": impact,
            "remediationSteps": remediation_steps,
            "executionDirective": execution_directive,
            "verificationCheck": verification_check,
        })

    # 1. Check .gitignore (SEC-04)
    gi_path = target_resolved / ".gitignore"
    if not gi_path.is_file():
        add_finding(
            "SEC-04", "SEC", "High", "high", ["HISN-A01"], ".gitignore", "gitignore_missing", None,
            "Missing .gitignore file in repository root.",
            "Private keys, vaults, and audit reports can be accidentally committed to Git.",
            ["Create .gitignore blocking *_LicenseVault/, *.hisnvault, private_key*, *.pem with !public_key.pem allowlist."],
            "Add HISN .gitignore rules preserving !public_key.pem and avoiding blanket *.enc.",
            "git check-ignore blocks private_key.hisnvault and allows public_key.pem.",
        )
    else:
        gi_lines = [ln.strip() for ln in gi_path.read_text(encoding="utf-8", errors="ignore").splitlines()]
        if not any("private_key" in ln or "hisnvault" in ln or "_LicenseVault" in ln for ln in gi_lines):
            add_finding(
                "SEC-04", "SEC", "High", "high", ["HISN-A01"], ".gitignore", "gitignore_vault_gap", 1,
                ".gitignore lacks vault/private-key exclusion rules.",
                "License vaults or private keys may be committed to version control.",
                ["Add *_LicenseVault/, *.hisnvault, private_key*, private_key.enc and !public_key.pem to .gitignore."],
                "Patch .gitignore before initializing any HISN key vault.",
                "git check-ignore blocks private_key.hisnvault and allows public_key.pem.",
            )
        if "*.pem" in gi_lines and "!public_key.pem" not in gi_lines and "!**/public_key.pem" not in gi_lines:
            add_finding(
                "SEC-04", "SEC", "Medium", "high", ["HISN-A01"], ".gitignore", "gitignore_blocks_public_key_pem", 1,
                ".gitignore blocks *.pem without !public_key.pem allowlist.",
                "Public key PEM required for reproducible ClientProtected builds would be hidden from Git.",
                ["Add !public_key.pem and !**/public_key.pem immediately below *.pem."],
                "Allowlist public_key.pem in .gitignore.",
                "git check-ignore returns non-zero for public_key.pem.",
            )

    # 2. Walk source tree
    for dirpath, dirnames, filenames in os.walk(target_resolved, followlinks=False):
        cur_dir = pathlib.Path(dirpath)
        kept = []
        for d in dirnames:
            sub = cur_dir / d
            if sub.is_symlink() and not _is_within(sub, target_resolved):
                skip_reasons["symlink_outside_target"] = skip_reasons.get("symlink_outside_target", 0) + 1
                files_skipped += 1
                continue
            if d.lower() in EXCLUDED_DIRS:
                skip_reasons[f"excluded_dir:{d.lower()}"] = skip_reasons.get(f"excluded_dir:{d.lower()}", 0) + 1
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            fpath = cur_dir / fname
            if fpath.is_symlink() and not _is_within(fpath, target_resolved):
                skip_reasons["symlink_outside_target"] = skip_reasons.get("symlink_outside_target", 0) + 1
                files_skipped += 1
                continue

            rel = str(fpath.relative_to(target_resolved)).replace("\\", "/")
            if rel.endswith("test-vectors/test_keys_DO_NOT_USE_IN_PROD.json"):
                skip_reasons["quarantined_test_vector"] = skip_reasons.get("quarantined_test_vector", 0) + 1
                files_skipped += 1
                continue
            try:
                size = fpath.stat().st_size
            except OSError:
                files_skipped += 1
                continue
            if size > MAX_TEXT_BYTES:
                skip_reasons["exceeds_max_text_bytes"] = skip_reasons.get("exceeds_max_text_bytes", 0) + 1
                files_skipped += 1
                continue

            files_scanned += 1
            bytes_scanned += size
            scanned_manifest.append(f"{rel}:{size}")
            raw_bytes = fpath.read_bytes()
            lower_name = fname.lower()
            is_doc_file = fpath.suffix.lower() in (".md", ".rst", ".adoc")
            is_test_file = any(seg.lower() in ("tests", "test", "__tests__") for seg in fpath.relative_to(target_resolved).parts)

            if "licen" in lower_name and fpath.suffix.lower() in (".cs", ".py", ".js", ".mjs", ".ts"):
                has_existing_licensing = True
            if lower_name in ("licensevalidator.cs", "licenseservice.cs"):
                license_validator_dirs.add(str(fpath.parent.relative_to(target_resolved)).replace("\\", "/"))

            # SEC-02: Recursive Base64/Hex decode
            if lower_name.endswith((".enc", ".key", ".vault")) or "private_key" in lower_name:
                is_fake, depth, fake_kind = _try_recursive_decode_for_private_key(raw_bytes, max_depth=3)
                if is_fake:
                    tag = _ephemeral_hmac_tag(ephemeral_hmac_key, rel + fake_kind)
                    add_finding(
                        "SEC-02", "SEC", "Critical", "high", ["HISN-A01"], rel, f"fake_encrypted_key_{lower_name}", 1,
                        f"REDACTED (type={fake_kind}, decode_depth={depth}, ephemeral_tag={tag})",
                        "Private key is merely encoded (Base64/Hex), not cryptographically encrypted.",
                        ["Delete exposed key file, rotate signing keypair, and store inside encrypted HISN-VAULT-V1 outside repo."],
                        "Replace disguised Base64/Hex private key with DPAPI or AES-256-GCM PBKDF2-600k vault.",
                        "Re-scan confirms zero Base64/Hex-decodable private keys.",
                    )
                    continue

            text = _read_text_multi_encoding(fpath)
            if text is None:
                continue

            # SEC-01: Plaintext private keys (require real PEM block or XML private exponent, avoiding doc/regex false positives)
            found_priv = False
            m_pem = PEM_BLOCK_RE.search(text)
            if m_pem and not is_doc_file:
                line_no = text.count("\n", 0, m_pem.start()) + 1
                tag = _ephemeral_hmac_tag(ephemeral_hmac_key, m_pem.group(0)[:64])
                add_finding(
                    "SEC-01", "SEC", "Critical", "high", ["HISN-A01"], rel, f"plaintext_pem_{lower_name}", line_no,
                    f"REDACTED (type=pem_private_key, ephemeral_tag={tag})",
                    "Plaintext private signing key stored inside source tree.",
                    ["Remove key from repo, rotate signing keypair, and store in encrypted HISN-VAULT-V1 outside Git."],
                    "Move private key to encrypted owner vault and scrub Git history if committed.",
                    "Zero private key markers exist in working tree.",
                )
                found_priv = True

            if not found_priv and not is_doc_file and XML_RSA_PRIV_RE.search(text):
                m_xml = XML_RSA_PRIV_RE.search(text)
                line_no = text.count("\n", 0, m_xml.start()) + 1
                tag = _ephemeral_hmac_tag(ephemeral_hmac_key, m_xml.group(0)[:64])
                add_finding(
                    "SEC-01", "SEC", "Critical", "high", ["HISN-A01"], rel, f"plaintext_xml_rsa_{lower_name}", line_no,
                    f"REDACTED (type=rsa_xml_private_key, ephemeral_tag={tag})",
                    "Plaintext RSA XML private key (<D>) stored inside source tree.",
                    ["Remove private_key.xml from src/, rotate keypair, and use encrypted HISN-VAULT-V1."],
                    "Delete plaintext XML private key and regenerate encrypted vault.",
                    "Zero <RSAKeyValue><D> files exist in repository.",
                )

            if "licen" in lower_name and XOR_KEY_RE.search(text):
                add_finding(
                    "SEC-02", "SEC", "Critical", "medium", ["HISN-A01", "HISN-A02"], rel, "static_xor_license_state", None,
                    "REDACTED (type=static_xor_obfuscation)",
                    "Static XOR obfuscation provides zero cryptographic integrity for license state.",
                    ["Re-verify full RSA-PSS-SHA256 license signature on load instead of trusting XOR-obfuscated state."],
                    "Replace SimpleObfuscate/XOR state persistence with cryptographic verification on load.",
                    "Tampering license state file fails closed.",
                )

            # Code-file checks (SEC-03, APP-02..10, CLEAN-03..04, HISN-A03..A08)
            if fpath.suffix.lower() in (".cs", ".py", ".js", ".mjs", ".ts", ".json", ".ps1", ".xml", ".config", ".yaml", ".yml", ".csproj", ".props"):
                for m in SECRET_ASSIGNMENT_RE.finditer(text):
                    key_name, val = m.group(1), m.group(2)
                    if val.startswith(("$", "{", "%", "<")) or val.lower() in ("changeme", "example", "placeholder", "your_secret_here"):
                        continue
                    line_no = text.count("\n", 0, m.start()) + 1
                    is_crit = any(k in key_name.lower() for k in ("pfx", "db", "connection", "webhook", "signing"))
                    add_finding(
                        "SEC-03", "SEC", "Critical" if is_crit else "High", "medium", ["HISN-A09"], rel, f"hardcoded_{key_name.lower()}", line_no,
                        f"REDACTED (type={key_name.lower()}, length={len(val)})",
                        "Hardcoded secret in source code can be extracted from source or compiled binaries.",
                        ["Remove hardcoded secret, inject via Secret Manager/environment, and rotate exposed value."],
                        f"Replace hardcoded {key_name} literal with externalized secret configuration.",
                        "Zero hardcoded secret assignments remain and canary value never appears in reports.",
                    )

                for m in BYTE_ARRAY_SECRET_RE.finditer(text):
                    key_name = m.group(1)
                    line_no = text.count("\n", 0, m.start()) + 1
                    add_finding(
                        "SEC-03", "SEC", "High", "medium", ["HISN-A09"], rel, f"hardcoded_bytes_{key_name.lower()}", line_no,
                        f"REDACTED (type={key_name.lower()}_byte_array)",
                        "Static secret byte array embedded in client code is trivially extractable.",
                        ["Document honest content-protection limits in THREAT_MODEL.md and migrate to HISN Content Profile (v1.2)."],
                        "Remove raw static secret byte arrays from client licensing verification paths.",
                        "Security review confirms no static secret gates license validation.",
                    )

                if not is_test_file and lower_name != "hisn_audit.py" and fpath.suffix.lower() in (".cs", ".py", ".js", ".mjs", ".ts", ".ps1", ".csproj", ".props", ".config"):
                    # APP-11 NuGet.config insecure HTTP feed
                    if lower_name == "nuget.config" and NUGET_HTTP_FEED_RE.search(text):
                        m = NUGET_HTTP_FEED_RE.search(text)
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-11", "APP", "High", "high", ["HISN-A11"], rel, "nuget_http_feed", ln,
                            "Insecure http:// package feed configured in NuGet.config",
                            "Unencrypted NuGet sources permit MITM package tampering.",
                            ["Restrict NuGet.config packageSources to trusted HTTPS feeds with packageSourceMapping."],
                            "Replace http:// NuGet feed URL with HTTPS.",
                            "NuGet.config contains HTTPS-only trusted feeds.",
                        )
                    # APP-02 Unsafe Deserialization
                    m = UNSAFE_DESER_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-02", "APP", "Critical", "high", [], rel, "unsafe_deserializer", ln,
                            f"Unsafe deserializer pattern detected: {m.group(0)[:40]}",
                            "Unsafe deserialization can lead to arbitrary Remote Code Execution (RCE).",
                            ["Replace with System.Text.Json, json.loads, or yaml.safe_load using closed DTO types."],
                            "Remove unsafe deserializer call and migrate to typed JSON parsing.",
                            "Zero unsafe deserializers found and round-trip tests pass.",
                        )
                    # APP-03 Path Traversal / XXE
                    m = XXE_UNSAFE_RE.search(text) or PATH_PREFIX_BYPASS_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        is_xxe = bool(XXE_UNSAFE_RE.search(m.group(0)))
                        add_finding(
                            "APP-03", "APP", "High", "medium", [], rel, "unsafe_xxe" if is_xxe else "path_prefix_bypass", ln,
                            "Unsafe XML DTD/Resolver configuration (XXE)" if is_xxe else "Path.GetFullPath().StartsWith() without trailing directory separator",
                            "Allows XXE entity expansion or sibling-prefix path traversal (e.g., C:\\base-evil).",
                            ["Set DtdProcessing.Prohibit + XmlResolver = null; append Path.DirectorySeparatorChar before StartsWith."],
                            "Harden XML parser settings and canonical path containment check.",
                            "XXE and sibling-prefix path traversal negative tests fail closed.",
                        )
                    # APP-04 Shell / SQL injection
                    m = SHELL_INJ_RE.search(text) or SQL_INJ_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-04", "APP", "High", "medium", [], rel, "command_or_sql_injection", ln,
                            "Potential OS command injection (shell=True/cmd.exe) or string-concatenated SQL detected",
                            "Allows command or SQL injection when untrusted inputs reach the sink.",
                            ["Use ArgumentList / subprocess(..., shell=False) and parameterized SQL exclusively."],
                            "Refactor shell/SQL invocation to safe parameterized API.",
                            "Injection metacharacter test inputs are treated strictly as literal data.",
                        )
                    # APP-05 TLS bypass
                    m = TLS_BYPASS_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-05", "APP", "High", "high", [], rel, "tls_validation_bypass", ln,
                            "TLS certificate validation bypass detected",
                            "Disabling TLS verification allows trivial MITM interception.",
                            ["Delete certificate bypass callback/flag and enforce OS TLS validation."],
                            "Remove TLS validation bypass immediately.",
                            "Invalid-certificate test request fails closed.",
                        )
                    # APP-06 Weak crypto
                    m = WEAK_CRYPTO_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-06", "APP", "High", "medium", ["HISN-A05"], rel, f"weak_crypto_{m.group(1).lower()}", ln,
                            f"Weak cryptographic primitive detected: {m.group(1)}",
                            "Broken/unauthenticated crypto primitives weaken integrity and confidentiality.",
                            ["Replace with SHA-256 / AES-256-GCM / RSA-PSS-SHA256."],
                            f"Replace {m.group(1)} with modern authenticated cryptography.",
                            "Static scan finds zero weak crypto primitives.",
                        )
                    # APP-07 Plaintext decryption to %TEMP%
                    m = TEMP_DECRYPT_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-07", "APP", "Medium", "medium", ["HISN-A09"], rel, "decrypt_to_temp_file", ln,
                            "Decryption routine appears to write plaintext into %TEMP%",
                            "Leaves decrypted protected assets exposed on disk.",
                            ["Decrypt protected assets strictly into MemoryStream without temp files."],
                            "Refactor asset decryption to in-memory MemoryStream.",
                            "Zero plaintext decrypted files are written to %TEMP%.",
                        )
                    # HISN-A04 Hand-rolled IndexOf JSON parsing in licensing
                    if "licen" in lower_name and HANDROLLED_LIC_JSON_RE.search(text):
                        m = HANDROLLED_LIC_JSON_RE.search(text)
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "HISN-A04", "HISN", "High", "high", [], rel, "handrolled_license_json_indexof", ln,
                            "Hand-rolled IndexOf JSON parsing in licensing module",
                            "Fragile manual string parsing breaks on escaped characters and undermines envelope integrity.",
                            ["Use System.Text.Json / json.loads with the closed HISN-LIC-V1 envelope parser."],
                            "Replace IndexOf JSON parsing with HisnVerifier.",
                            "Golden envelope and tamper tests pass.",
                        )
                    # APP-08 Assembly.Location in single-file
                    m = ASSEMBLY_LOC_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-08", "APP", "Medium", "high", [], rel, "assembly_location_single_file", ln,
                            "Assembly.GetExecutingAssembly().Location fails in PublishSingleFile=true builds",
                            "Returns empty string in single-file executables causing broken runtime path resolution.",
                            ["Use AppContext.BaseDirectory instead."],
                            "Replace Assembly.GetExecutingAssembly().Location with AppContext.BaseDirectory.",
                            "Single-file publish runs cleanly with zero IL3000 warnings.",
                        )
                    # APP-09 HTTP auto-update
                    m = HTTP_UPDATE_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-09", "APP", "Critical", "medium", [], rel, "insecure_http_updater", ln,
                            "Auto-updater referencing insecure http:// URL detected",
                            "Unencrypted/unsigned auto-update channel equals RCE on all clients.",
                            ["Enforce HTTPS and cryptographic signature verification before executing updates."],
                            "Migrate updater to HTTPS + verified Authenticode/RSA-PSS manifest.",
                            "Tampered update package is rejected before execution.",
                        )
                    # APP-10 Electron unsafe prefs
                    m = ELECTRON_UNSAFE_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "APP-10", "APP", "Critical", "high", [], rel, "electron_unsafe_webpreferences", ln,
                            f"Insecure Electron webPreferences flag: {m.group(1)}",
                            "Allows renderer XSS to escalate directly to Node.js arbitrary code execution.",
                            ["Set nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true."],
                            "Harden BrowserWindow webPreferences and add strict CSP.",
                            "All BrowserWindow configs pass Electron security checks.",
                        )
                    # CLEAN-03 Empty catch / except: pass
                    m = EMPTY_CATCH_CS_RE.search(text) or EMPTY_EXCEPT_PY_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "CLEAN-03", "CLEAN", "High", "medium", ["HISN-A02"], rel, "silent_empty_catch", ln,
                            "Silent empty catch/except block swallows failures",
                            "Swallowing exceptions hides security/IO failures and causes unpredictable runtime state.",
                            ["Return explicit typed error status or log sanitized diagnostics."],
                            "Replace empty catch/except with explicit fail-closed error handling.",
                            "Zero empty catch/except blocks remain in security or I/O paths.",
                        )
                    # CLEAN-04 / HISN-A07 Production test backdoors
                    m = TEST_BACKDOOR_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "HISN-A07", "HISN", "Critical", "high", ["CLEAN-04"], rel, f"prod_backdoor_{m.group(1)}", ln,
                            f"Production test/mutator backdoor method '{m.group(1)}' found in source",
                            "Public test state or public key mutators weaken client protection integrity.",
                            ["Remove SetTestState/SetPublicKey from production builds; use sealed immutable verifier."],
                            f"Delete public {m.group(1)} from production source and isolate mocks in tests/.",
                            "Static scan finds zero SetTestState/SetPublicKey mutators.",
                        )
                    # HISN-A05 Legacy RSACryptoServiceProvider
                    if "licen" in lower_name and LEGACY_RSA_CSP_RE.search(text):
                        ln = text.count("\n", 0, LEGACY_RSA_CSP_RE.search(text).start()) + 1
                        add_finding(
                            "HISN-A05", "HISN", "High", "high", ["APP-06"], rel, "legacy_rsa_csp", ln,
                            "Legacy RSACryptoServiceProvider used in licensing (does not support RSA-PSS on net48)",
                            "Prevents unified RSA-PSS-SHA256 (saltLength=32) verification across platforms.",
                            ["Use RSACng on net48 and RSA.Create() on .NET 8/10 with RSASignaturePadding.Pss."],
                            "Replace RSACryptoServiceProvider with HisnCrypto RSACng/RSA.Create().",
                            "net48 and net10 interop tests pass against golden test-vectors.",
                        )
                    # HISN-A08 OwnerUnprotected default build flavor
                    m = OWNER_DEFAULT_RE.search(text)
                    if m:
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "HISN-A08", "HISN", "High", "high", [], rel, "owner_unprotected_default", ln,
                            "Build configuration defaults to OwnerUnprotected instead of ClientProtected",
                            "Omitting a build property can accidentally ship an unprotected binary to clients.",
                            ["Default HisnBuildType to ClientProtected and block OwnerUnprotected in CI/Release."],
                            "Adopt templates/release/HisnDualBuild.props with ClientProtected default.",
                            "Default build without extra flags enforces ClientProtected.",
                        )
                    # HISN-A03 Volatile HWID signals
                    if ("machine" in lower_name or "hwid" in lower_name or "licen" in lower_name) and VOLATILE_HWID_RE.search(text):
                        m = VOLATILE_HWID_RE.search(text)
                        ln = text.count("\n", 0, m.start()) + 1
                        add_finding(
                            "HISN-A03", "HISN", "High", "high", [], rel, f"volatile_hwid_{m.group(1).lower()}", ln,
                            f"Volatile signal '{m.group(1)}' used in hardware fingerprint",
                            "Renaming a drive, updating Windows, or switching user account breaks legitimate licenses.",
                            ["Migrate to 4-signal OEM-filtered HISN-HWID-V1 (SMBIOS, MachineGuid, CPU, Disk) with anchored_v1."],
                            f"Remove {m.group(1)} from HWID computation.",
                            "HWID module passes test-vectors/hwid_cases.v1.json.",
                        )

    # CLEAN-02 Duplicate licensing modules
    if len(license_validator_dirs) > 1:
        add_finding(
            "CLEAN-02", "CLEAN", "High", "high", ["HISN-A07"], sorted(license_validator_dirs)[0], "duplicate_licensing_modules", None,
            f"Multiple overlapping licensing directories detected ({len(license_validator_dirs)} locations)",
            "Shadow licensing modules create maintenance confusion and security drift.",
            ["Consolidate into one single authoritative *.Licensing project and delete legacy copies."],
            "Remove duplicate licensing namespaces and keep one sealed Hisn.Licensing module.",
            "Only one licensing module exists across the entire solution.",
        )

    # 3. Release Directory Scan (SEC-05 & APP-11)
    if release_dir is None:
        rules_not_assessed.append({
            "ruleId": "SEC-05",
            "reason": "No --release-dir provided; client release leak scan was NOT executed (never falsely marked PASS)."
        })
    else:
        rel_resolved = release_dir.resolve()
        if not rel_resolved.is_dir():
            raise FileNotFoundError(f"Release directory not found: {rel_resolved}")
        for fpath in rel_resolved.rglob("*"):
            if not fpath.is_file():
                continue
            rel_name = str(fpath.relative_to(rel_resolved)).replace("\\", "/")
            low_rel = rel_name.lower()
            for pat in FORBIDDEN_RELEASE_PATTERNS:
                if pat in low_rel:
                    add_finding(
                        "SEC-05", "SEC", "Critical", "high", ["HISN-A11"], f"release://{rel_name}", f"leaked_file_{pat}", None,
                        f"REDACTED (type=forbidden_release_artifact, pattern={pat})",
                        "Owner tool, private key, vault, or dev config leaked into client release directory.",
                        ["Remove leaked file from client release pipeline and re-run Test-HisnClientRelease.ps1."],
                        "Isolate client release build from owner tools and vaults.",
                        "Re-scan of --release-dir returns zero SEC-05 findings.",
                    )
            if low_rel.endswith(".pdb"):
                add_finding(
                    "APP-11", "APP", "Medium", "high", ["HISN-A11"], f"release://{rel_name}", "shipped_pdb_in_release", None,
                    "Internal debug symbol file (.pdb) shipped inside client --release-dir",
                    "Debug symbols expose internal symbol names and paths unnecessarily to end users.",
                    ["Archive .pdb symbols privately for crash triage instead of shipping in client installer."],
                    "Exclude *.pdb from client release package unless explicitly required.",
                    "Client --release-dir contains no unintended .pdb files.",
                )
            try:
                sz = fpath.stat().st_size
            except OSError:
                continue
            if sz > MAX_BINARY_BYTES:
                skip_reasons["release_binary_exceeds_50mb"] = skip_reasons.get("release_binary_exceeds_50mb", 0) + 1
                files_skipped += 1
                continue
            files_scanned += 1
            bytes_scanned += sz
            raw_rel_bytes = fpath.read_bytes()
            ascii_view = raw_rel_bytes.decode("ascii", errors="ignore")
            utf16_view = raw_rel_bytes.decode("utf-16le", errors="ignore")
            for marker in (*PRIVATE_KEY_MARKERS, "HISNVLT1", "</D></RSAKeyValue>", "SetTestState", "HISN_OWNER_UNPROTECTED"):
                if marker in ascii_view or marker in utf16_view:
                    tag = _ephemeral_hmac_tag(ephemeral_hmac_key, rel_name + marker)
                    enc_note = "utf16le" if (marker in utf16_view and marker not in ascii_view) else "ascii"
                    add_finding(
                        "SEC-05", "SEC", "Critical", "high", ["HISN-A11"], f"release://{rel_name}", f"leaked_marker_{marker}", None,
                        f"REDACTED (type=binary_or_resource_secret_marker, encoding={enc_note}, ephemeral_tag={tag})",
                        "Private key, vault, or owner/test marker detected inside client binary/EmbeddedResource/file.",
                        ["Strip private key or test hooks from outputs and rotate compromised key immediately."],
                        "Ensure only public_key.pem is embedded in ClientProtected builds.",
                        "Re-scan of --release-dir confirms zero secret markers.",
                    )

    # 3.5 Optional bounded Git History secret scan (--git-history --max-commits 500)
    if git_history:
        for gh in _scan_git_history(target_resolved, max_commits, ephemeral_hmac_key):
            add_finding(
                "SEC-01", "SEC", "Critical", "high", ["HISN-A01"], f"git://{gh['commit']}/{gh['file']}", f"git_history_key_{gh['commit']}", None,
                f"REDACTED (type=git_history_private_key, commit={gh['commit']}, ephemeral_tag={gh['tag']})",
                "Private key previously entered Git history; deleting it from HEAD does NOT revoke exposure.",
                ["Rotate/revoke exposed key immediately, scrub history with git filter-repo/BFG, force-push, and enable GitHub Push Protection."],
                "Rotate compromised keypair and rewrite Git history before release.",
                "git log scan across history returns zero private key markers.",
            )

    # 4. Passive SCA (APP-01)
    osv_snapshot_date: str | None = None
    if sca_mode == "passive":
        sca_hits, osv_snapshot_date, sca_notes = _run_passive_sca(target_resolved, osv_path)
        limitations.extend(sca_notes)
        for hit in sca_hits:
            add_finding(
                "APP-01", "SCA", hit["severity"], "high", [], hit["file"], f"cve_{hit['package'].lower()}_{hit['advisoryId']}", None,
                f"Vulnerable {hit['ecosystem']} package {hit['package']}=={hit['version']} ({hit['advisoryId']})",
                hit["summary"],
                [f"Upgrade {hit['package']} to >= {hit['fixedIn']} and regenerate lockfile."],
                f"Update {hit['package']} in {hit['file']} to >= {hit['fixedIn']}.",
                "Passive SCA scan reports zero known CVEs.",
            )
    else:
        rules_not_assessed.append({
            "ruleId": "APP-01",
            "reason": "SCA not executed (pass --sca-mode passive for lockfile/OSV offline check)."
        })

    if scope == "secure-code-only":
        for i in range(1, 13):
            rules_not_applicable.append({"ruleId": f"HISN-A{i:02d}", "reason": "Mode S (secure-code-only) — licensing not requested."})

    # 5. Dual-Axis Decision Table (strict, no false greens!)
    prot_findings = [f for f in findings if f["layer"] in ("SEC", "HISN")]
    app_findings = [f for f in findings if f["layer"] in ("APP", "SCA")]
    clean_findings = [f for f in findings if f["layer"] == "CLEAN"]

    if scope == "secure-code-only":
        protection_gate = "N/A"
    elif any(f["severity"] == "Critical" and f["confidence"] == "high" for f in prot_findings):
        protection_gate = "BLOCK"
    elif any(f["severity"] == "High" or (f["severity"] == "Critical" and f["confidence"] != "high") for f in prot_findings) or any(r["ruleId"] == "SEC-05" for r in rules_not_assessed):
        protection_gate = "FIX-FIRST"
    else:
        protection_gate = "GO"

    if any(f["severity"] == "Critical" and f["confidence"] == "high" for f in app_findings):
        product_risk = "Critical"
    elif any(f["severity"] == "High" or (f["severity"] == "Critical" and f["confidence"] != "high") for f in app_findings):
        product_risk = "High"
    elif any(r["ruleId"] == "APP-01" for r in rules_not_assessed):
        product_risk = "NOT_ASSESSED"
    elif any(f["severity"] == "Medium" for f in app_findings):
        product_risk = "Medium"
    elif any(f["severity"] == "Low" for f in app_findings):
        product_risk = "Low"
    else:
        product_risk = "None"

    code_hygiene_status = "NEEDS_CLEANUP" if clean_findings else "CLEAN"

    gate_rank = {"GO": 0, "FIX-FIRST": 1, "BLOCK": 2, "N/A": 0}
    risk_to_gate = {"Critical": "BLOCK", "High": "FIX-FIRST", "NOT_ASSESSED": "FIX-FIRST", "Medium": "GO", "Low": "GO", "None": "GO"}
    mapped_risk_gate = "GO" if scope == "protection-only" else risk_to_gate[product_risk]

    sec_crit_mode_s = scope == "secure-code-only" and any(f["layer"] == "SEC" and f["severity"] == "Critical" and f["confidence"] == "high" for f in findings)
    top_rank = 2 if sec_crit_mode_s else max(gate_rank[protection_gate], gate_rank[mapped_risk_gate])
    if scope == "secure-code-only" and code_hygiene_status == "NEEDS_CLEANUP" and top_rank < 1:
        top_rank = 1
    overall_decision = "BLOCK" if top_rank == 2 else "FIX-FIRST" if top_rank == 1 else "GO"

    by_sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    by_layer = {"SEC": 0, "APP": 0, "CLEAN": 0, "HISN": 0, "SCA": 0}
    root_causes: set[str] = set()
    for f in findings:
        by_sev[f["severity"]] += 1
        by_layer[f["layer"]] += 1
        canonical = min([f["ruleId"], *f["mapsTo"]])
        root_causes.add(f"{canonical}|{f['filePath']}")

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    git_commit, is_dirty = _read_git_fingerprint(target_resolved)
    root_hash = hashlib.sha256("\n".join(sorted(scanned_manifest)).encode("utf-8")).hexdigest()
    resolved_project_mode = project_mode if project_mode in ("greenfield", "retrofit") else ("retrofit" if has_existing_licensing else "greenfield")

    report: dict[str, Any] = {
        "schemaVersion": 1,
        "toolVersion": TOOL_VERSION,
        "rulesetVersion": RULESET_VERSION,
        "auditedAtUtc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "projectName": target_resolved.name,
        "projectMode": resolved_project_mode,
        "scope": scope,
        "scaMode": sca_mode,
        "osvSnapshotDateUtc": osv_snapshot_date,
        "releaseDir": str(release_dir.resolve()) if release_dir else None,
        "detectedStacks": _detect_stacks(target_resolved),
        "targetFingerprint": {"gitCommit": git_commit, "isDirty": is_dirty, "rootHash": root_hash},
        "coverage": {
            "filesScanned": files_scanned,
            "filesSkipped": files_skipped,
            "bytesScanned": bytes_scanned,
            "skipReasons": skip_reasons,
            "durationMs": elapsed_ms,
        },
        "protectionGate": protection_gate,
        "productRisk": product_risk,
        "codeHygieneStatus": code_hygiene_status,
        "overallDecision": overall_decision,
        "summary": {
            "totalFindings": len(findings),
            "dedupedRootCauses": len(root_causes),
            "bySeverity": by_sev,
            "byLayer": by_layer,
        },
        "findings": findings,
        "suppressions": suppressions,
        "rulesNotApplicable": rules_not_applicable,
        "rulesNotAssessed": rules_not_assessed,
        "limitations": limitations,
        "ownerQuestionnaire": [
            {"id": "Q1", "question": "Who holds the encrypted owner vault and private signing key, and is access exclusive?", "status": "PENDING", "answer": None},
            {"id": "Q2", "question": "Are encrypted offline vault backups stored off-machine and restore-tested?", "status": "PENDING", "answer": None},
            {"id": "Q3", "question": "Who is authorized to issue licenses or clock-unlock tokens, and how is issuance audited?", "status": "PENDING", "answer": None},
            {"id": "Q4", "question": "What distribution/update channel ships releases to clients (Installer, Portable, Auto-Updater, Store)?", "status": "PENDING", "answer": None},
            {"id": "Q5", "question": "Is an Authenticode code-signing certificate available for client executables and installers?", "status": "PENDING", "answer": None},
            {"id": "Q6", "question": "Does the product collect any PII, telemetry, or crash reports?", "status": "PENDING", "answer": None},
            {"id": "Q7", "question": "Is the accepted threat model aligned with THREAT_MODEL.md?", "status": "PENDING", "answer": None},
            {"id": "Q8", "question": "Has this repository ever been pushed to public Git/cloud or shared with third parties?", "status": "PENDING", "answer": None},
        ],
        "manualReviewChecklist": [
            {"id": "M1", "item": "Service-layer Bypass Path Audit (guards in Core services, not UI buttons only)", "status": "PENDING", "notes": "Confirm before GO"},
            {"id": "M2", "item": "Fail-closed startup verification + ValidateNow() on every protected command", "status": "PENDING", "notes": "Confirm before GO"},
            {"id": "M3", "item": "HISN-A12 readiness: licensing verifier passes golden test-vectors & 14 negative tests", "status": "PENDING", "notes": "Confirm before GO"},
        ],
        "protectionSurface": {
            "protectedOperations": [],
            "alwaysAllowedOperations": ["Launch", "CopyRequestCode", "ImportLicense", "PasteLicense", "OpenUserExistingFiles", "HelpAbout", "SwitchLanguage"],
            "bypassRisks": [],
        },
    }

    if any(m["status"] == "PENDING" for m in report["manualReviewChecklist"]) and report["overallDecision"] == "GO":
        report["overallDecision"] = "FIX-FIRST"
        if report["protectionGate"] == "GO":
            report["protectionGate"] = "FIX-FIRST"

    baseline_diff: dict[str, list[str]] | None = None
    if baseline_path and baseline_path.is_file():
        prev = json.loads(baseline_path.read_text(encoding="utf-8"))
        prev_ids = {f["findingId"] for f in prev.get("findings", [])}
        cur_ids = {f["findingId"] for f in findings}
        baseline_diff = {
            "fixedFindingIds": sorted(prev_ids - cur_ids),
            "newFindingIds": sorted(cur_ids - prev_ids),
            "unchangedFindingIds": sorted(prev_ids & cur_ids),
        }

    out_resolved.mkdir(parents=True, exist_ok=True)
    if "json" in formats:
        (out_resolved / f"hisn-audit-report-{target_resolved.name}.v1.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    if "md" in formats:
        (out_resolved / f"HISN_AUDIT_REPORT_{target_resolved.name}.md").write_text(
            _render_markdown(report, baseline_diff), encoding="utf-8"
        )
    if "sarif" in formats:
        (out_resolved / f"hisn-audit-report-{target_resolved.name}.sarif").write_text(
            json.dumps(_to_sarif(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    exit_code = 0 if report["overallDecision"] == "GO" else 1
    return report, exit_code


def _render_markdown(r: dict[str, Any], baseline_diff: dict[str, list[str]] | None = None) -> str:
    lines = [
        f"# HISN Pre-Protection Security & Clean Code Audit Report — `{r['projectName']}`",
        "",
        f"**Overall Decision:** `{r['overallDecision']}` | **Protection Gate:** `{r['protectionGate']}` | **Product Risk:** `{r['productRisk']}` | **Code Hygiene:** `{r['codeHygieneStatus']}` | **Scope:** `{r['scope']}`",
        "",
        f"- Audited At (UTC): `{r['auditedAtUtc']}` | Tool: `v{r['toolVersion']}` | SCA: `{r['scaMode']}` (OSV: `{r['osvSnapshotDateUtc'] or 'N/A'}`)",
        f"- Detected Stacks: `{', '.join(r['detectedStacks'])}` | Release Dir: `{r['releaseDir'] or 'NOT_PROVIDED (SEC-05 NOT_ASSESSED)'}`",
        f"- Coverage: `{r['coverage']['filesScanned']}` files scanned, `{r['coverage']['filesSkipped']}` skipped in `{r['coverage']['durationMs']} ms`",
        f"- Findings: `{r['summary']['totalFindings']}` (Deduped Root Causes: `{r['summary']['dedupedRootCauses']}`)",
        "",
        "> **Safety Guarantee:** 100% read-only audit; zero target code executed in passive mode; all secrets redacted with anti-oracle rules.",
        "",
    ]
    if baseline_diff is not None:
        lines.extend([
            "## Baseline Diff",
            f"- Fixed: `{len(baseline_diff['fixedFindingIds'])}` | New: `{len(baseline_diff['newFindingIds'])}` | Unchanged: `{len(baseline_diff['unchangedFindingIds'])}`",
            "",
        ])
    lines.extend(["## Findings", ""])
    if not r["findings"]:
        lines.append("_No automated findings in current scope._")
    else:
        lines.append("| Rule | Layer | Severity | Confidence | Location | Redacted Evidence | Execution Directive |")
        lines.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            loc = f"`{f['filePath']}`" + (f":{f['lineNumber']}" if f["lineNumber"] else "")
            lines.append(f"| `{f['ruleId']}` | `{f['layer']}` | **{f['severity']}** | `{f['confidence']}` | {loc} | `{f['redactedEvidence']}` | {f['executionDirective']} |")
    lines.extend(["", "## Rules Not Assessed", ""])
    for na in r["rulesNotAssessed"]:
        lines.append(f"- **`{na['ruleId']}`:** {na['reason']}")
    lines.extend(["", "## Manual Review Checklist", ""])
    for m in r["manualReviewChecklist"]:
        lines.append(f"- [{m['status']}] **`{m['id']}`** — {m['item']} ({m['notes']})")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="HISN Pre-Protection Security, Clean Code & Release Auditor (v1.1)")
    parser.add_argument("--target", required=True, help="Target project directory (read-only)")
    parser.add_argument("--out-dir", required=True, help="Output directory strictly OUTSIDE --target")
    parser.add_argument("--release-dir", default=None, help="Explicit client release dir (overrides bin/ exclusions)")
    parser.add_argument("--scope", choices=["full", "protection-only", "secure-code-only"], default="full")
    parser.add_argument("--sca-mode", choices=["not_run", "passive"], default="not_run")
    parser.add_argument("--format", default="json,md", help="Comma-separated output formats: json,md,sarif")
    parser.add_argument("--baseline", default=None, help="Previous JSON audit report for findingId diffing")
    parser.add_argument("--git-history", action="store_true", help="Scan bounded Git commit history for leaked private keys")
    parser.add_argument("--max-commits", type=int, default=500, help="Max commits to inspect when --git-history is set")
    parser.add_argument("--project-mode", choices=["auto", "greenfield", "retrofit"], default="auto")
    parser.add_argument("--allow-high-suppression", action="store_true")
    parser.add_argument("--allow-fix-first", action="store_true")
    args = parser.parse_args()

    try:
        fmts = tuple(x.strip().lower() for x in args.format.split(",") if x.strip())
        report, exit_code = run_audit(
            target_dir=pathlib.Path(args.target),
            out_dir=pathlib.Path(args.out_dir),
            release_dir=pathlib.Path(args.release_dir) if args.release_dir else None,
            scope=args.scope,
            sca_mode=args.sca_mode,
            allow_high_suppression=args.allow_high_suppression,
            formats=fmts,
            baseline_path=pathlib.Path(args.baseline) if args.baseline else None,
            git_history=args.git_history,
            max_commits=args.max_commits,
            project_mode=args.project_mode,
        )
        print(
            f"[HISN AUDIT] Project={report['projectName']} Overall={report['overallDecision']} "
            f"ProtectionGate={report['protectionGate']} ProductRisk={report['productRisk']} "
            f"CodeHygiene={report['codeHygieneStatus']} Findings={report['summary']['totalFindings']}"
        )
        if args.allow_fix_first and report["overallDecision"] == "FIX-FIRST":
            return 0
        return exit_code
    except Exception as ex:
        print(f"[HISN AUDIT ERROR] {ex}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
