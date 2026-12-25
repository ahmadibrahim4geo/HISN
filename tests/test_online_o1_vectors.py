#!/usr/bin/env python3
"""
Tests for HISN Online v1.0 Phase O1 golden vectors:
- v1 offline verifier MUST reject schemaVersion 2 Hybrid license fail-closed
- Server key attempting to sign HISN-LIC-V1 MUST fail (Key Purpose Pinning)
- Server key cert claiming HISN-LIC-V1 MUST fail (KeyPurposeMismatch)
- Hybrid lease transitions Active -> Grace -> VerificationPending (NEVER Expired lockout!)
- Subscription lease transitions Active -> Grace -> Expired
- Hybrid lease with wrong licenseId rejected (LicenseIdMismatch)
- Lease replay with wrong nonce rejected (NonceMismatch)
- Revocation bundle enforces monotonic seq (RevocationRollback) and fresh update expiry
- HISN-POP-V1 canonicalization, empty body SHA-256, ±5m clock window, and replay rejection
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import hisn_crypto_ref as core  # noqa: E402
import hisn_online_ref as online  # noqa: E402

VECTORS = ROOT / "test-vectors"


class TestHisnOnlineO1Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vec = json.loads((VECTORS / "online_v1_vectors.json").read_text(encoding="utf-8"))
        cls.hwid = json.loads((VECTORS / "hwid_cases.v1.json").read_text(encoding="utf-8"))
        cls.root_pub = core.load_public_pem(cls.vec["rootPublicKeyPem"].encode("ascii"))
        cls.dev_pub = core.load_public_pem(cls.vec["devicePopKey"]["publicKeyPem"].encode("ascii"))
        cls.now_utc = core.parse_utc(cls.vec["evaluationNowUtc"])
        cls.base_comp = cls.hwid["referenceProfiles"]["full4"]["components"]
        cls.product_id = cls.vec["productId"]

    def test_v1_verifier_rejects_schema_version_2_and_server_forged_license(self) -> None:
        ok_v2, st_v2, _ = core.verify_license(
            self.vec["hybridSchemaV2License"], self.root_pub, self.product_id, self.base_comp, self.now_utc
        )
        self.assertFalse(ok_v2)
        self.assertEqual(st_v2, "UnsupportedSchemaVersion")

        ok_forged, st_forged, _ = core.verify_license(
            self.vec["forgedLicenseByServerKey"], self.root_pub, self.product_id, self.base_comp, self.now_utc
        )
        self.assertFalse(ok_forged)
        self.assertEqual(st_forged, "KeyMismatch")

    def test_key_purpose_pinning_blocks_illegal_server_cert(self) -> None:
        ok, st, _, _ = online.verify_server_key_cert(
            self.vec["illegalPurposeKeyCert"], self.root_pub, online.LEASE_FORMAT, self.now_utc
        )
        self.assertFalse(ok)
        self.assertEqual(st, "KeyPurposeMismatch")

    def test_hybrid_lease_active_grace_and_verification_pending_never_locks_out(self) -> None:
        lease = self.vec["validHybridLease"]
        nonce = self.vec["expectedLeaseNonce"]
        lic_id = self.vec["expectedHybridLicenseId"]

        # Active (day 0)
        ok, st, _ = online.verify_lease(lease, self.root_pub, self.product_id, self.base_comp, self.now_utc, nonce, lic_id)
        self.assertTrue(ok)
        self.assertEqual(st, "Active")

        # Grace (day 40)
        ok, st, _ = online.verify_lease(lease, self.root_pub, self.product_id, self.base_comp, self.now_utc + dt.timedelta(days=40), nonce, lic_id)
        self.assertTrue(ok)
        self.assertEqual(st, "Grace")

        # Beyond 30+30 (day 75) -> VerificationPending (continues working, NOT Expired!)
        ok, st, _ = online.verify_lease(lease, self.root_pub, self.product_id, self.base_comp, self.now_utc + dt.timedelta(days=75), nonce, lic_id)
        self.assertTrue(ok)
        self.assertEqual(st, "VerificationPending")

        # Wrong licenseId rejected
        ok_bad, st_bad, _ = online.verify_lease(lease, self.root_pub, self.product_id, self.base_comp, self.now_utc, nonce, "OTHER-LIC-ID")
        self.assertFalse(ok_bad)
        self.assertEqual(st_bad, "LicenseIdMismatch")

        # Wrong nonce rejected
        ok_n, st_n, _ = online.verify_lease(lease, self.root_pub, self.product_id, self.base_comp, self.now_utc, "WrongNonce_12345678", lic_id)
        self.assertFalse(ok_n)
        self.assertEqual(st_n, "NonceMismatch")

    def test_subscription_lease_expires_after_grace(self) -> None:
        sub = self.vec["validSubscriptionLease"]
        nonce = self.vec["expectedLeaseNonce"]

        ok_a, st_a, _ = online.verify_lease(sub, self.root_pub, self.product_id, self.base_comp, self.now_utc, nonce)
        self.assertTrue(ok_a and st_a == "Active")

        ok_g, st_g, _ = online.verify_lease(sub, self.root_pub, self.product_id, self.base_comp, self.now_utc + dt.timedelta(days=10), nonce)
        self.assertTrue(ok_g and st_g == "Grace")

        ok_e, st_e, _ = online.verify_lease(sub, self.root_pub, self.product_id, self.base_comp, self.now_utc + dt.timedelta(days=15), nonce)
        self.assertFalse(ok_e)
        self.assertEqual(st_e, "Expired")

    def test_revocation_bundle_monotonic_seq_and_freshness(self) -> None:
        rev = self.vec["validRevocationBundleSeq10"]

        ok, st, pay = online.verify_revocation_bundle(rev, self.root_pub, self.now_utc, last_seen_seq=5)
        self.assertTrue(ok and st == "ValidRevocationBundle" and pay["seq"] == 10)

        # Rollback (seq 10 < lastSeenSeq 11) rejected!
        ok_rb, st_rb, _ = online.verify_revocation_bundle(rev, self.root_pub, self.now_utc, last_seen_seq=11)
        self.assertFalse(ok_rb)
        self.assertEqual(st_rb, "RevocationRollback")

        # Stale update past expiresAtUtc rejected as update!
        ok_exp, st_exp, _ = online.verify_revocation_bundle(rev, self.root_pub, self.now_utc + dt.timedelta(days=20), last_seen_seq=5)
        self.assertFalse(ok_exp)
        self.assertEqual(st_exp, "RevocationUpdateExpired")

    def test_pop_request_canonicalization_window_and_replay(self) -> None:
        pv = self.vec["popVectors"]["postRefresh"]
        seen: set[str] = set()

        ok, st = online.verify_pop_request(
            self.dev_pub, pv["method"], pv["rawPathAndQuery"], pv["activationId"],
            pv["timestampUtc"], pv["nonce"], pv["bodyUtf8"].encode("utf-8"), pv["signature"],
            self.now_utc, seen,
        )
        self.assertTrue(ok and st == "ValidPop")

        # Replay same nonce rejected!
        ok2, st2 = online.verify_pop_request(
            self.dev_pub, pv["method"], pv["rawPathAndQuery"], pv["activationId"],
            pv["timestampUtc"], pv["nonce"], pv["bodyUtf8"].encode("utf-8"), pv["signature"],
            self.now_utc, seen,
        )
        self.assertFalse(ok2)
        self.assertEqual(st2, "POP_NONCE_REPLAY")

        # Outside ±5m clock skew window rejected!
        ok3, st3 = online.verify_pop_request(
            self.dev_pub, pv["method"], pv["rawPathAndQuery"], pv["activationId"],
            pv["timestampUtc"], pv["nonce"], pv["bodyUtf8"].encode("utf-8"), pv["signature"],
            self.now_utc + dt.timedelta(minutes=10), set(),
        )
        self.assertFalse(ok3)
        self.assertEqual(st3, "CLOCK_SKEW_TOO_LARGE")

        # DELETE with empty body verified
        dv = self.vec["popVectors"]["deleteEmptyBody"]
        ok4, st4 = online.verify_pop_request(
            self.dev_pub, dv["method"], dv["rawPathAndQuery"], dv["activationId"],
            dv["timestampUtc"], dv["nonce"], b"", dv["signature"],
            self.now_utc, set(),
        )
        self.assertTrue(ok4 and st4 == "ValidPop")

    def test_signed_denial_hisn_deny_v1(self) -> None:
        deny = self.vec["validSignedDenial"]
        nonce = self.vec["expectedDenyNonce"]
        lic_id = self.vec["expectedHybridLicenseId"]

        ok, st, pay = online.verify_deny(
            deny, self.root_pub, "ACT-2026-00000001", nonce, self.now_utc, expected_license_id=lic_id
        )
        self.assertTrue(ok)
        self.assertEqual(st, "Revoked")
        self.assertEqual(pay["reason"], "refunded")

        # Wrong nonce must be rejected!
        ok_bad, st_bad, _ = online.verify_deny(
            deny, self.root_pub, "ACT-2026-00000001", "WrongDenyNonce_123456", self.now_utc, expected_license_id=lic_id
        )
        self.assertFalse(ok_bad)
        self.assertEqual(st_bad, "NonceMismatch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
