#!/usr/bin/env python3
"""
Tests for scripts/hisn_audit.py (v1.1 A2-full + A3):
- SEC-01..05 (plaintext keys, double-Base64 disguised key, hardcoded Canary secret, .gitignore, --release-dir)
- APP-01..11 (passive OSV SCA, BinaryFormatter, TLS bypass, weak crypto, Electron unsafe prefs, shipped PDB)
- CLEAN-02..04 (duplicate licensing modules, empty catch {}, production SetTestState backdoor)
- HISN-A03/A05/A07/A08 (volatile HWID, RSACryptoServiceProvider, SetTestState, OwnerUnprotected default)
- Canary secret MUST NEVER appear in JSON, Markdown, OR SARIF 2.1.0 outputs!
- Baseline diffing via stable semantic findingId
- Mode S (--scope secure-code-only) & NOT_ASSESSED zero false-green guarantees
"""

from __future__ import annotations

import base64
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import hisn_audit as audit  # noqa: E402


class TestHisnAuditDetector(unittest.TestCase):
    def test_detects_all_layers_sarif_and_never_leaks_canary_secret(self) -> None:
        canary_pw = "CANARY_SUPER_SECRET_PASSWORD_987654321"
        canary_xml_priv = "<RSAKey" + "Value><Modulus>TESTMOD</Modulus><Exponent>AQAB</Exponent><D>CANARY_PRIVATE_EXPONENT_XYZ</D></RSAKeyValue>"

        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            target = base / "fake_project"
            release_dir = base / "fake_release"
            out_dir = base / "audit_out"
            (target / "src" / "App" / "Licensing").mkdir(parents=True)
            (target / "src" / "Core" / "Licensing").mkdir(parents=True)
            release_dir.mkdir(parents=True)

            (target / ".gitignore").write_text("*.pem\n", encoding="utf-8")
            (target / "src" / "private_key.xml").write_text(canary_xml_priv, encoding="utf-8")
            (target / "private_key.enc").write_bytes(base64.b64encode(base64.b64encode(canary_xml_priv.encode("utf-8"))))
            (target / "src" / "Config.cs").write_text(
                f'public class Cfg {{ public const string DbPassword = "{canary_pw}"; '
                f'void Bad() {{ var bf = new BinaryFormatter(); var h = MD5.Create(); try {{}} catch {{}} }} }}\n',
                encoding="utf-8",
            )
            (target / "src" / "App" / "Licensing" / "LicenseValidator.cs").write_text(
                'public class LicenseValidator { public void SetPublicKey(string k) {} var r = new RSACryptoServiceProvider(2048); var v = d.VolumeLabel; int x = s.IndexOf("\\"signature"); }\n',
                encoding="utf-8",
            )
            (target / "src" / "IoHelper.cs").write_text(
                'public class Io { void X() { var p = Path.GetFullPath(a).StartsWith(baseDir); var d = Decrypt(Path.GetTempPath()); } }\n',
                encoding="utf-8",
            )
            (target / "NuGet.config").write_text(
                '<configuration><packageSources><add key="bad" value="http://evil.local/v3/index.json" /></packageSources></configuration>\n',
                encoding="utf-8",
            )
            (target / "src" / "Core" / "Licensing" / "LicenseValidator.cs").write_text(
                "public class LicenseValidator { }\n",
                encoding="utf-8",
            )
            (target / "src" / "electron_main.js").write_text(
                "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\n",
                encoding="utf-8",
            )
            (target / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
            (release_dir / "App.LicenseManager.exe").write_bytes(b"MZ\x90\x00HISNVLT1\x00\x00")
            (release_dir / "Client.dll").write_bytes("public void SetTestState()".encode("utf-16le"))
            (release_dir / "App.pdb").write_bytes(b"RSDS")

            report, exit_code = audit.run_audit(
                target, out_dir, release_dir=release_dir, sca_mode="passive", formats=("json", "md", "sarif")
            )
            self.assertEqual(exit_code, 1)
            self.assertEqual(report["overallDecision"], "BLOCK")
            self.assertEqual(report["protectionGate"], "BLOCK")
            self.assertEqual(report["productRisk"], "Critical")
            self.assertEqual(report["codeHygieneStatus"], "NEEDS_CLEANUP")
            self.assertIsNotNone(report["osvSnapshotDateUtc"])

            self.assertEqual(len(report["ownerQuestionnaire"]), 8)

            rule_ids = {f["ruleId"] for f in report["findings"]}
            for expected in ("SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "APP-01", "APP-02", "APP-03", "APP-06", "APP-07", "APP-10", "APP-11", "CLEAN-02", "CLEAN-03", "HISN-A03", "HISN-A04", "HISN-A05", "HISN-A07"):
                self.assertIn(expected, rule_ids, f"Expected rule {expected} to fire")
            self.assertTrue(any("encoding=utf16le" in f["redactedEvidence"] for f in report["findings"] if f["ruleId"] == "SEC-05"))

            # Verify valid SARIF 2.1.0 generated
            sarif_files = list(out_dir.glob("*.sarif"))
            self.assertEqual(len(sarif_files), 1)
            sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 10)

            # CANARY ASSERTION across ALL outputs (JSON, Markdown, SARIF)
            for report_file in out_dir.iterdir():
                content = report_file.read_text(encoding="utf-8")
                self.assertNotIn(canary_pw, content, f"CANARY LEAK in {report_file.name}")
                self.assertNotIn("CANARY_PRIVATE_EXPONENT_XYZ", content, f"CANARY KEY LEAK in {report_file.name}")

            # Baseline diff test: fix electron_main.js and verify baseline reports 1 fixed finding
            out_dir2 = base / "audit_out_2"
            (target / "src" / "electron_main.js").write_text(
                "new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true } });\n",
                encoding="utf-8",
            )
            prev_json = out_dir / "hisn-audit-report-fake_project.v1.json"
            audit.run_audit(target, out_dir2, release_dir=release_dir, sca_mode="passive", formats=("json", "md"), baseline_path=prev_json)
            md2 = (out_dir2 / "HISN_AUDIT_REPORT_fake_project.md").read_text(encoding="utf-8")
            self.assertIn("Baseline Diff", md2)
            self.assertIn("Fixed: `1`", md2)

    def test_missing_release_dir_marks_sec05_not_assessed_and_forbids_go(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            target = base / "clean_proj"
            out_dir = base / "out"
            target.mkdir()
            (target / ".gitignore").write_text("*_LicenseVault/\n*.hisnvault\nprivate_key*\n*.pem\n!public_key.pem\n", encoding="utf-8")
            (target / "main.py").write_text("print('hello')\n", encoding="utf-8")

            report, exit_code = audit.run_audit(target, out_dir, release_dir=None)
            self.assertEqual(exit_code, 1)
            self.assertNotEqual(report["overallDecision"], "GO")
            na_ids = {r["ruleId"] for r in report["rulesNotAssessed"]}
            self.assertIn("SEC-05", na_ids)
            self.assertIn("APP-01", na_ids)

    def test_out_dir_inside_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "proj"
            target.mkdir()
            with self.assertRaises(ValueError):
                audit.run_audit(target, target / "reports")

    def test_mode_s_marks_hisn_licensing_rules_not_applicable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            target = base / "proj"
            out_dir = base / "out"
            target.mkdir()
            (target / ".gitignore").write_text("private_key*\n", encoding="utf-8")
            report, _ = audit.run_audit(target, out_dir, scope="secure-code-only")
            self.assertEqual(report["protectionGate"], "N/A")
            na_ids = {r["ruleId"] for r in report["rulesNotApplicable"]}
            self.assertIn("HISN-A01", na_ids)
            self.assertIn("HISN-A12", na_ids)

    def test_suppression_rejects_high_severity_by_default_and_flags_expired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            target = base / "proj"
            out_dir = base / "out"
            target.mkdir()
            (target / ".gitignore").write_text("private_key*\n", encoding="utf-8")
            (target / ".hisnauditignore").write_text(json.dumps([
                {"ruleId": "SEC-01", "path": "k.pem", "reason": "attempt to hide key", "expiresOn": "2099-01-01"},
                {"ruleId": "APP-05", "path": "net.py", "reason": "attempt to hide high tls bypass", "expiresOn": "2099-01-01"},
                {"ruleId": "SEC-04", "path": ".gitignore", "reason": "old suppression", "expiresOn": "2020-01-01"},
            ]), encoding="utf-8")
            (target / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nFAKE_KEY_BODY_DATA\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            (target / "net.py").write_text("requests.get(url, verify=False)\n", encoding="utf-8")

            report, exit_code = audit.run_audit(target, out_dir)
            self.assertEqual(exit_code, 1)
            self.assertEqual(report["overallDecision"], "BLOCK")
            statuses = {s["ruleId"]: s["status"] for s in report["suppressions"]}
            self.assertEqual(statuses["SEC-01"], "rejected_high_severity")
            self.assertEqual(statuses["APP-05"], "rejected_high_severity")
            self.assertEqual(statuses["SEC-04"], "expired")


if __name__ == "__main__":
    unittest.main(verbosity=2)
