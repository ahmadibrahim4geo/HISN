#!/usr/bin/env python3
"""Tests for the production Python template templates/python/hisn_licensing.py."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "templates" / "python"))

import hisn_licensing as tpl  # noqa: E402

VECTORS = ROOT / "test-vectors"


class TestPythonTemplate(unittest.TestCase):
    def test_template_verifies_golden_vectors_and_feature_guard(self) -> None:
        keys = json.loads((VECTORS / "test_keys_DO_NOT_USE_IN_PROD.json").read_text(encoding="utf-8"))
        hwid = json.loads((VECTORS / "hwid_cases.v1.json").read_text(encoding="utf-8"))
        valid = json.loads((VECTORS / "valid_envelopes.v1.json").read_text(encoding="utf-8"))
        invalid = json.loads((VECTORS / "invalid_envelopes.v1.json").read_text(encoding="utf-8"))

        pub_pem = keys["primary"]["publicKeyPem"]
        comp = hwid["referenceProfiles"]["full4"]["components"]
        now_utc = dt.datetime.fromisoformat(valid["evaluationNowUtc"].replace("Z", "+00:00"))
        verifier = tpl.HisnVerifier(pub_pem, valid["productId"], valid["appVersion"])

        # Valid licenses
        for lic in valid["licenses"]:
            ok, st, v = verifier.verify_license(lic["compact"], comp, now_utc)
            self.assertTrue(ok, f"{lic['id']} failed: {st}")
            self.assertEqual(v.payload["licenseId"], lic["expectedLicenseId"])

        # Invalid saltLength=64 and schemaVersion=2 rejected
        for inv in invalid["cases"]:
            v2 = tpl.HisnVerifier(
                pub_pem, valid["productId"], valid["appVersion"],
                revoked_kids=set(inv.get("revokedKids", [])),
                revoked_license_ids=set(inv.get("revokedLicenseIds", [])),
            )
            ok, st, _ = v2.verify_license(json.dumps(inv["envelope"]), comp, now_utc)
            self.assertFalse(ok, f"{inv['id']} should fail")
            self.assertEqual(st, inv["expectedStatus"])

        # Service-layer HisnFeatureGuard + DualStoreClockGuard
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            lic_file = base / "license.hisnlic"
            clk = tpl.DualStoreClockGuard(valid["productId"], base / "p.clk", base / "s.clk", b"py-secret", 1800)
            cur_time = [now_utc + dt.timedelta(days=5)]
            guard = tpl.HisnFeatureGuard(verifier, lic_file, lambda: comp, clk, lambda: cur_time[0])

            self.assertEqual(guard.ensure_allowed("Export"), (False, "LicenseFileMissing"))
            lic_file.write_text(valid["licenses"][1]["compact"], encoding="utf-8")
            self.assertEqual(guard.ensure_allowed("Export"), (True, "Activated"))

            # Clock rollback triggers ClockTampered
            cur_time[0] = now_utc + dt.timedelta(days=4)
            self.assertEqual(guard.ensure_allowed("Export"), (False, "ClockTampered"))

            # Single-use unlock & replay rejection
            unl = valid["clockUnlock"]
            self.assertTrue(verifier.verify_and_apply_unlock(unl["compact"], unl["expectedLicenseId"], comp, unl["expectedNonce"], clk, now_utc + dt.timedelta(days=5, minutes=10)))
            self.assertFalse(verifier.verify_and_apply_unlock(unl["compact"], unl["expectedLicenseId"], comp, unl["expectedNonce"], clk, now_utc + dt.timedelta(days=5, minutes=11)))

            # HISN-REQ-V1 create & parse roundtrip
            req = tpl.create_activation_request(valid["productId"], valid["appVersion"], comp)
            ok_req, st_req, req_pay = tpl.parse_activation_request(req)
            self.assertTrue(ok_req and st_req == "ValidRequest" and req_pay["productId"] == valid["productId"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
