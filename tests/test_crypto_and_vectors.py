#!/usr/bin/env python3
"""
Comprehensive positive & negative tests for HISN v1 golden test-vectors,
RSA-PSS-SHA256 (saltLength=32), HWID v1 (anchored_v1 & strict),
HISN-REQ-V1, HISN-UNLOCK-V1 replay guard, and HISN-VAULT-V1 AES-256-GCM.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import hisn_crypto_ref as hisn  # noqa: E402

VECTORS_DIR = ROOT / "test-vectors"


class TestHisnGoldenVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = json.loads((VECTORS_DIR / "test_keys_DO_NOT_USE_IN_PROD.json").read_text(encoding="utf-8"))
        cls.hwid_cases = json.loads((VECTORS_DIR / "hwid_cases.v1.json").read_text(encoding="utf-8"))
        cls.valid = json.loads((VECTORS_DIR / "valid_envelopes.v1.json").read_text(encoding="utf-8"))
        cls.invalid = json.loads((VECTORS_DIR / "invalid_envelopes.v1.json").read_text(encoding="utf-8"))

        cls.pub_key = hisn.load_public_pem(cls.keys["primary"]["publicKeyPem"].encode("ascii"))
        cls.priv_key = hisn.load_private_pem(cls.keys["primary"]["privateKeyPem"].encode("ascii"))
        cls.now_utc = hisn.parse_utc(cls.valid["evaluationNowUtc"])
        cls.base_comp = cls.hwid_cases["referenceProfiles"]["full4"]["components"]
        cls.product_id = cls.valid["productId"]

    def test_kid_derivation_matches_spki_der(self) -> None:
        self.assertEqual(hisn.compute_kid(self.pub_key), self.keys["primary"]["kid"])
        self.assertEqual(hisn.compute_spki_sha256(self.pub_key), self.keys["primary"]["publicKeySpkiSha256"])

    def test_hwid_normalization_and_oem_filtering(self) -> None:
        for case in self.hwid_cases["normalizationCases"]:
            with self.subTest(raw=case["raw"]):
                self.assertEqual(hisn.normalize_hwid_signal(case["raw"]), case["expectedNormalized"])

    def test_hwid_reference_profiles_deterministic_hashes(self) -> None:
        for name, ref in self.hwid_cases["referenceProfiles"].items():
            with self.subTest(profile=name):
                computed = hisn.build_hwid_profile(self.product_id, ref["raw"])
                self.assertEqual(computed["components"], ref["components"])
                self.assertEqual(computed["hwidHash"], ref["hwidHash"])
                self.assertEqual(computed["displayCode"], ref["displayCode"])

    def test_hwid_match_policy_cases(self) -> None:
        for case in self.hwid_cases["matchCases"]:
            with self.subTest(case=case["id"], desc=case["description"]):
                ok, status = hisn.match_hwid(case["issued"], case["current"], policy=case["policy"])
                self.assertEqual(ok, case["expectedMatch"])
                self.assertEqual(status, case["expectedStatus"])

    def test_valid_licenses_json_and_compact_with_whitespace(self) -> None:
        for lic in self.valid["licenses"]:
            with self.subTest(lic_id=lic["id"]):
                ok_json, status_json, payload_json = hisn.verify_license(
                    json.dumps(lic["envelope"]),
                    self.pub_key,
                    self.product_id,
                    self.base_comp,
                    self.now_utc,
                    app_version=self.valid["appVersion"],
                )
                self.assertTrue(ok_json, f"Expected valid JSON license, got {status_json}")
                self.assertEqual(status_json, "Activated")
                self.assertEqual(payload_json["licenseId"], lic["expectedLicenseId"])

                # Compact paste code with simulated WhatsApp/email line breaks and spaces
                wrapped = "\n  " + lic["compact"][:40] + "\r\n  " + lic["compact"][40:120] + " \n" + lic["compact"][120:] + "  "
                ok_c, status_c, payload_c = hisn.verify_license(
                    wrapped,
                    self.pub_key,
                    self.product_id,
                    self.base_comp,
                    self.now_utc,
                    app_version=self.valid["appVersion"],
                )
                self.assertTrue(ok_c, f"Expected valid compact HISN1 license, got {status_c}")
                self.assertEqual(status_c, "Activated")
                self.assertEqual(payload_c["licenseId"], lic["expectedLicenseId"])

    def test_missing_public_key_fails_closed(self) -> None:
        lic = self.valid["licenses"][0]
        ok, status, payload = hisn.verify_license(
            lic["compact"], None, self.product_id, self.base_comp, self.now_utc
        )
        self.assertFalse(ok)
        self.assertEqual(status, "MissingPublicKey")
        self.assertIsNone(payload)

    def test_malformed_inputs_fail_closed(self) -> None:
        for bad in ["", "   ", "{not json", "[]", "HISN1.only.three", "WRONG.RP256.a.b.c"]:
            with self.subTest(bad=bad):
                ok, status, _ = hisn.verify_license(bad, self.pub_key, self.product_id, self.base_comp, self.now_utc)
                self.assertFalse(ok)
                self.assertEqual(status, "MalformedEnvelope")

    def test_all_invalid_envelopes_rejected_with_exact_reason(self) -> None:
        for case in self.invalid["cases"]:
            with self.subTest(case=case["id"], desc=case["description"]):
                ok, status, payload = hisn.verify_license(
                    case["envelope"],
                    self.pub_key,
                    self.product_id,
                    self.base_comp,
                    self.now_utc,
                    app_version=self.invalid["appVersion"],
                    revoked_kids=set(case.get("revokedKids", [])),
                    revoked_license_ids=set(case.get("revokedLicenseIds", [])),
                )
                self.assertFalse(ok, f"Expected failure for {case['id']}")
                self.assertEqual(status, case["expectedStatus"])
                self.assertIsNone(payload)

    def test_activation_request_valid_and_corrupted_checksum(self) -> None:
        req = self.valid["activationRequest"]
        ok, status, payload = hisn.parse_activation_request(req["code"])
        self.assertTrue(ok)
        self.assertEqual(status, "ValidRequest")
        self.assertEqual(payload["nonce"], req["expectedNonce"])

        ok_bad, status_bad, _ = hisn.parse_activation_request(self.invalid["corruptedRequestCode"])
        self.assertFalse(ok_bad)
        self.assertEqual(status_bad, "RequestChecksumMismatch")

    def test_clock_unlock_single_use_and_replay_rejection(self) -> None:
        unl = self.valid["clockUnlock"]
        consumed: set[str] = set()

        ok1, status1, payload1 = hisn.verify_unlock_token(
            unl["compact"],
            self.pub_key,
            unl["expectedLicenseId"],
            self.base_comp,
            unl["expectedNonce"],
            consumed,
        )
        self.assertTrue(ok1)
        self.assertEqual(status1, "ClockUnlocked")
        self.assertEqual(payload1["nonce"], unl["expectedNonce"])

        # Replaying the exact same unlock token MUST fail
        ok2, status2, _ = hisn.verify_unlock_token(
            unl["compact"],
            self.pub_key,
            unl["expectedLicenseId"],
            self.base_comp,
            unl["expectedNonce"],
            consumed,
        )
        self.assertFalse(ok2)
        self.assertEqual(status2, "UnlockNonceAlreadyConsumed")

        # Wrong nonce mismatch MUST fail
        ok3, status3, _ = hisn.verify_unlock_token(
            unl["compact"],
            self.pub_key,
            unl["expectedLicenseId"],
            self.base_comp,
            "DifferentExpectedNonce1234",
            set(),
        )
        self.assertFalse(ok3)
        self.assertEqual(status3, "UnlockNonceMismatch")

    def test_encrypted_vault_decrypt_wrong_password_and_tamper(self) -> None:
        v = self.valid["encryptedVault"]
        blob = hisn.b64url_decode(v["vaultBlobB64"])
        decrypted_pem = hisn.decrypt_vault_aes_gcm(blob, v["password"])
        loaded_priv = hisn.load_private_pem(decrypted_pem)
        self.assertEqual(hisn.compute_kid(loaded_priv.public_key()), v["expectedKid"])

        with self.assertRaises(Exception):
            hisn.decrypt_vault_aes_gcm(blob, "WrongPassword!")

        # Flip 1 byte in ciphertext/AAD -> must fail authentication
        tampered_blob = bytearray(blob)
        tampered_blob[-1] ^= 0xFF
        with self.assertRaises(Exception):
            hisn.decrypt_vault_aes_gcm(bytes(tampered_blob), v["password"])

        # Weak iterations rejected
        with self.assertRaises(ValueError):
            hisn.encrypt_vault_aes_gcm(decrypted_pem, "pw", iterations=10_000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
