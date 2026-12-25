#!/usr/bin/env python3
"""
HISN Online v1.0 (Phase O1) Reference Cryptographic Contracts & Golden Vector Generator.

Implements:
- HISN-KEYCERT-V1 (offline_root signs short-lived server signing key certificates)
- Key Purpose Pinning (server keys NEVER allowed to sign HISN-LIC-V1!)
- HISN-LEASE-V1 (Hybrid with mandatory licenseId + VerificationPending continuity, Subscription, Trial, Floating)
- HISN-REV-V1 (monotonic seq anti-rollback + expiresAtUtc update freshness)
- HISN-DENY-V1 (signed immediate revocation proof; unsigned HTTP errors never revoke client)
- HISN-POP-V1 (RSA-PSS-SHA256 saltLength=32 canonical request Proof-of-Possession)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import pathlib
import sys
import urllib.parse
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import hisn_crypto_ref as core  # noqa: E402

KEYCERT_FORMAT = "HISN-KEYCERT-V1"
LEASE_FORMAT = "HISN-LEASE-V1"
REV_FORMAT = "HISN-REV-V1"
DENY_FORMAT = "HISN-DENY-V1"
POP_DOMAIN = "HISN-POP-V1"

SERVER_ALLOWED_PURPOSES = frozenset({LEASE_FORMAT, REV_FORMAT, DENY_FORMAT, core.UNLOCK_FORMAT})
EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def issue_server_key_cert(
    root_priv: rsa.RSAPrivateKey,
    server_pub: rsa.RSAPublicKey,
    purposes: list[str],
    not_before_utc: dt.datetime,
    not_after_utc: dt.datetime,
) -> dict[str, Any]:
    root_kid = core.compute_kid(root_priv.public_key())
    srv_spki_der = core.export_public_spki_der(server_pub)
    srv_kid = hashlib.sha256(srv_spki_der).hexdigest()[:16]
    payload = {
        "schemaVersion": 1,
        "kid": srv_kid,
        "publicKeySpkiB64": core.b64url_encode(srv_spki_der),
        "alg": core.ALG_RSAPSS_SHA256,
        "purposes": purposes,
        "notBeforeUtc": core.format_utc(not_before_utc),
        "notAfterUtc": core.format_utc(not_after_utc),
    }
    payload_b64 = core.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    msg = f"{KEYCERT_FORMAT}|{core.ALG_RSAPSS_SHA256}|{root_kid}|{payload_b64}".encode("utf-8")
    sig_b64 = core.b64url_encode(core.sign_rsa_pss(root_priv, msg))
    return {
        "format": KEYCERT_FORMAT,
        "alg": core.ALG_RSAPSS_SHA256,
        "rootKid": root_kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
    }


def verify_server_key_cert(
    cert: dict[str, Any],
    root_pub: rsa.RSAPublicKey,
    required_purpose: str,
    now_utc: dt.datetime,
    revoked_kids: set[str] | None = None,
) -> tuple[bool, str, rsa.RSAPublicKey | None, str]:
    if not isinstance(cert, dict) or cert.get("format") != KEYCERT_FORMAT:
        return False, "MalformedKeyCert", None, ""
    if cert.get("alg") != core.ALG_RSAPSS_SHA256:
        return False, "AlgorithmMismatch", None, ""
    expected_root_kid = core.compute_kid(root_pub)
    if not hmac.compare_digest(str(cert.get("rootKid", "")).encode("ascii"), expected_root_kid.encode("ascii")):
        return False, "RootKeyMismatch", None, ""
    try:
        payload_bytes = core.b64url_decode(cert["payloadB64"])
        sig_bytes = core.b64url_decode(cert["signature"])
    except Exception:
        return False, "MalformedEncoding", None, ""

    msg = f"{KEYCERT_FORMAT}|{cert['alg']}|{cert['rootKid']}|{cert['payloadB64']}".encode("utf-8")
    if not core.verify_rsa_pss(root_pub, msg, sig_bytes):
        return False, "InvalidKeyCertSignature", None, ""

    payload = json.loads(payload_bytes.decode("utf-8"))
    if payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None, ""

    kid = payload.get("kid", "")
    if revoked_kids and kid in revoked_kids:
        return False, "KeyRevoked", None, ""

    # Enforce strict Key Purpose Pinning: server keys may NEVER carry HISN-LIC-V1!
    purposes = set(payload.get("purposes", []))
    if core.LICENSE_FORMAT in purposes or required_purpose not in SERVER_ALLOWED_PURPOSES or required_purpose not in purposes:
        return False, "KeyPurposeMismatch", None, ""

    nb = core.parse_utc(payload["notBeforeUtc"])
    na = core.parse_utc(payload["notAfterUtc"])
    now_norm = now_utc.astimezone(dt.timezone.utc)
    if now_norm < nb or now_norm > na:
        return False, "KeyCertExpiredOrNotYetValid", None, ""

    spki_der = core.b64url_decode(payload["publicKeySpkiB64"])
    if hashlib.sha256(spki_der).hexdigest()[:16] != kid:
        return False, "KidSpkiMismatch", None, ""
    pub = serialization.load_der_public_key(spki_der)
    if not isinstance(pub, rsa.RSAPublicKey):
        return False, "InvalidPublicKey", None, ""
    return True, "ValidKeyCert", pub, kid


def issue_lease(server_priv: rsa.RSAPrivateKey, server_key_cert: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    kid = core.compute_kid(server_priv.public_key())
    payload_b64 = core.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    msg = f"{LEASE_FORMAT}|{core.ALG_RSAPSS_SHA256}|{kid}|{payload_b64}".encode("utf-8")
    sig_b64 = core.b64url_encode(core.sign_rsa_pss(server_priv, msg))
    return {
        "format": LEASE_FORMAT,
        "alg": core.ALG_RSAPSS_SHA256,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
        "serverKeyCert": server_key_cert,
    }


def verify_lease(
    envelope: dict[str, Any],
    root_pub: rsa.RSAPublicKey,
    expected_product_id: str,
    current_hwid: dict[str, str | None],
    now_utc: dt.datetime,
    expected_nonce: str | None = None,
    expected_hybrid_license_id: str | None = None,
    revoked_kids: set[str] | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(envelope, dict) or envelope.get("format") != LEASE_FORMAT:
        return False, "UnsupportedFormat", None
    if envelope.get("alg") != core.ALG_RSAPSS_SHA256:
        return False, "AlgorithmMismatch", None

    ok_cert, cert_st, srv_pub, cert_kid = verify_server_key_cert(
        envelope.get("serverKeyCert"), root_pub, LEASE_FORMAT, now_utc, revoked_kids=revoked_kids
    )
    if not ok_cert or srv_pub is None:
        return False, cert_st, None
    if not hmac.compare_digest(str(envelope.get("kid", "")).encode("ascii"), cert_kid.encode("ascii")):
        return False, "KeyMismatch", None

    try:
        payload_bytes = core.b64url_decode(envelope["payloadB64"])
        sig_bytes = core.b64url_decode(envelope["signature"])
    except Exception:
        return False, "MalformedEncoding", None

    msg = f"{LEASE_FORMAT}|{envelope['alg']}|{envelope['kid']}|{envelope['payloadB64']}".encode("utf-8")
    if not core.verify_rsa_pss(srv_pub, msg, sig_bytes):
        return False, "InvalidSignature", None

    payload = json.loads(payload_bytes.decode("utf-8"))
    if payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    if payload.get("productId") != expected_product_id:
        return False, "ProductMismatch", None
    if expected_nonce is not None and not hmac.compare_digest(str(payload.get("nonce", "")).encode("utf-8"), expected_nonce.encode("utf-8")):
        return False, "NonceMismatch", None

    mode = payload.get("licenseMode")
    if mode == "Hybrid":
        if not payload.get("licenseId") or (expected_hybrid_license_id and payload["licenseId"] != expected_hybrid_license_id):
            return False, "LicenseIdMismatch", None

    ok_hw, hw_st = core.match_hwid(payload.get("hwidComponents"), current_hwid, payload.get("hwidMatchPolicy", "anchored_v1"))
    if not ok_hw:
        return False, hw_st, None

    now_norm = now_utc.astimezone(dt.timezone.utc)
    nb = core.parse_utc(payload["notBeforeUtc"])
    lease_exp = core.parse_utc(payload["leaseExpiresAtUtc"])
    grace_end = core.parse_utc(payload["graceEndsAtUtc"])
    if now_norm < nb:
        return False, "NotYetValid", None
    if now_norm <= lease_exp:
        return True, "Active", payload
    if now_norm <= grace_end:
        return True, "Grace", payload
    # Critical Hybrid rule: perpetual Hybrid customers NEVER lock out offline -> VerificationPending!
    if mode == "Hybrid":
        return True, "VerificationPending", payload
    return False, "Expired", payload


def issue_revocation_bundle(server_priv: rsa.RSAPrivateKey, server_key_cert: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    kid = core.compute_kid(server_priv.public_key())
    payload_b64 = core.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    msg = f"{REV_FORMAT}|{core.ALG_RSAPSS_SHA256}|{kid}|{payload_b64}".encode("utf-8")
    sig_b64 = core.b64url_encode(core.sign_rsa_pss(server_priv, msg))
    return {
        "format": REV_FORMAT,
        "alg": core.ALG_RSAPSS_SHA256,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
        "serverKeyCert": server_key_cert,
    }


def verify_revocation_bundle(
    bundle: dict[str, Any],
    root_pub: rsa.RSAPublicKey,
    now_utc: dt.datetime,
    last_seen_seq: int,
    revoked_kids: set[str] | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(bundle, dict) or bundle.get("format") != REV_FORMAT:
        return False, "UnsupportedFormat", None
    if bundle.get("alg") != core.ALG_RSAPSS_SHA256:
        return False, "AlgorithmMismatch", None
    ok_cert, cert_st, srv_pub, cert_kid = verify_server_key_cert(
        bundle.get("serverKeyCert"), root_pub, REV_FORMAT, now_utc, revoked_kids=revoked_kids
    )
    if not ok_cert or srv_pub is None:
        return False, cert_st, None
    if not hmac.compare_digest(str(bundle.get("kid", "")).encode("ascii"), cert_kid.encode("ascii")):
        return False, "KeyMismatch", None

    try:
        payload_bytes = core.b64url_decode(bundle["payloadB64"])
        sig_bytes = core.b64url_decode(bundle["signature"])
    except Exception:
        return False, "MalformedEncoding", None

    msg = f"{REV_FORMAT}|{bundle['alg']}|{bundle['kid']}|{bundle['payloadB64']}".encode("utf-8")
    if not core.verify_rsa_pss(srv_pub, msg, sig_bytes):
        return False, "InvalidSignature", None

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, "MalformedPayload", None
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    if payload.get("seq", 0) < last_seen_seq:
        return False, "RevocationRollback", None
    try:
        exp = core.parse_utc(payload["expiresAtUtc"])
    except Exception:
        return False, "MalformedTimestamp", None
    if now_utc.astimezone(dt.timezone.utc) > exp:
        return False, "RevocationUpdateExpired", None
    return True, "ValidRevocationBundle", payload


def issue_deny(server_priv: rsa.RSAPrivateKey, server_key_cert: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    kid = core.compute_kid(server_priv.public_key())
    payload_b64 = core.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    msg = f"{DENY_FORMAT}|{core.ALG_RSAPSS_SHA256}|{kid}|{payload_b64}".encode("utf-8")
    sig_b64 = core.b64url_encode(core.sign_rsa_pss(server_priv, msg))
    return {
        "format": DENY_FORMAT,
        "alg": core.ALG_RSAPSS_SHA256,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
        "serverKeyCert": server_key_cert,
    }


def verify_deny(
    envelope: dict[str, Any],
    root_pub: rsa.RSAPublicKey,
    expected_activation_id: str,
    expected_nonce: str,
    now_utc: dt.datetime,
    expected_license_id: str | None = None,
    revoked_kids: set[str] | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(envelope, dict) or envelope.get("format") != DENY_FORMAT:
        return False, "UnsupportedFormat", None
    if envelope.get("alg") != core.ALG_RSAPSS_SHA256:
        return False, "AlgorithmMismatch", None
    ok_cert, cert_st, srv_pub, cert_kid = verify_server_key_cert(
        envelope.get("serverKeyCert"), root_pub, DENY_FORMAT, now_utc, revoked_kids=revoked_kids
    )
    if not ok_cert or srv_pub is None:
        return False, cert_st, None
    if not hmac.compare_digest(str(envelope.get("kid", "")).encode("ascii"), cert_kid.encode("ascii")):
        return False, "KeyMismatch", None
    try:
        payload_bytes = core.b64url_decode(envelope["payloadB64"])
        sig_bytes = core.b64url_decode(envelope["signature"])
    except Exception:
        return False, "MalformedEncoding", None
    msg = f"{DENY_FORMAT}|{envelope['alg']}|{envelope['kid']}|{envelope['payloadB64']}".encode("utf-8")
    if not core.verify_rsa_pss(srv_pub, msg, sig_bytes):
        return False, "InvalidSignature", None
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, "MalformedPayload", None
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    if payload.get("activationId") != expected_activation_id:
        return False, "ActivationIdMismatch", None
    if expected_license_id is not None and payload.get("licenseId") != expected_license_id:
        return False, "LicenseIdMismatch", None
    if not hmac.compare_digest(str(payload.get("nonce", "")).encode("utf-8"), expected_nonce.encode("utf-8")):
        return False, "NonceMismatch", None
    return True, "Revoked", payload


def canonicalize_pop_path(raw_path_and_query: str) -> str:
    parsed = urllib.parse.urlsplit(raw_path_and_query)
    clean_path = parsed.path.rstrip("/") or "/"
    if not parsed.query:
        return clean_path
    pairs = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    return f"{clean_path}?{urllib.parse.urlencode(pairs)}"


def build_pop_signing_input(
    method: str,
    raw_path_and_query: str,
    activation_id: str,
    timestamp_utc: str,
    nonce: str,
    raw_body: bytes,
) -> bytes:
    canon_path = canonicalize_pop_path(raw_path_and_query)
    body_hash = hashlib.sha256(raw_body).hexdigest()
    return f"{POP_DOMAIN}|{method.upper()}|{canon_path}|{activation_id}|{timestamp_utc}|{nonce}|{body_hash}".encode("utf-8")


def sign_pop_request(
    device_priv: rsa.RSAPrivateKey,
    method: str,
    raw_path_and_query: str,
    activation_id: str,
    timestamp_utc: str,
    nonce: str,
    raw_body: bytes,
) -> str:
    msg = build_pop_signing_input(method, raw_path_and_query, activation_id, timestamp_utc, nonce, raw_body)
    return core.b64url_encode(core.sign_rsa_pss(device_priv, msg))


def verify_pop_request(
    device_pub: rsa.RSAPublicKey,
    method: str,
    raw_path_and_query: str,
    activation_id: str,
    timestamp_utc: str,
    nonce: str,
    raw_body: bytes,
    sig_b64: str,
    server_now_utc: dt.datetime,
    seen_nonces: set[str],
    window_seconds: int = 300,
) -> tuple[bool, str]:
    try:
        req_time = core.parse_utc(timestamp_utc)
    except Exception:
        return False, "MalformedTimestamp"
    if abs((server_now_utc.astimezone(dt.timezone.utc) - req_time).total_seconds()) > window_seconds:
        return False, "CLOCK_SKEW_TOO_LARGE"
    replay_key = f"{activation_id}|{nonce}"
    if replay_key in seen_nonces:
        return False, "POP_NONCE_REPLAY"
    try:
        sig_bytes = core.b64url_decode(sig_b64)
    except Exception:
        return False, "MalformedEncoding"
    msg = build_pop_signing_input(method, raw_path_and_query, activation_id, timestamp_utc, nonce, raw_body)
    if not core.verify_rsa_pss(device_pub, msg, sig_bytes):
        return False, "InvalidPopSignature"
    seen_nonces.add(replay_key)
    return True, "ValidPop"


def generate_online_o1_vectors(out_dir: pathlib.Path) -> None:
    keys = json.loads((out_dir / "test_keys_DO_NOT_USE_IN_PROD.json").read_text(encoding="utf-8"))
    hwid = json.loads((out_dir / "hwid_cases.v1.json").read_text(encoding="utf-8"))
    root_priv = core.load_private_pem(keys["primary"]["privateKeyPem"].encode("ascii"))
    root_pub = core.load_public_pem(keys["primary"]["publicKeyPem"].encode("ascii"))

    srv_priv, srv_pub = core.generate_rsa_keypair(2048)
    dev_priv, dev_pub = core.generate_rsa_keypair(2048)

    now_ref = dt.datetime(2026, 12, 25, 16, 0, 0, tzinfo=dt.timezone.utc)
    product_id = "HISN.TestProduct"
    base_comp = hwid["referenceProfiles"]["full4"]["components"]
    base_hash = hwid["referenceProfiles"]["full4"]["hwidHash"]

    srv_cert = issue_server_key_cert(
        root_priv,
        srv_pub,
        [LEASE_FORMAT, REV_FORMAT, DENY_FORMAT, core.UNLOCK_FORMAT],
        now_ref - dt.timedelta(days=1),
        now_ref + dt.timedelta(days=90),
    )

    # Illegal cert claiming HISN-LIC-V1 (must be rejected by Key Purpose Pinning!)
    illegal_cert = issue_server_key_cert(
        root_priv,
        srv_pub,
        [core.LICENSE_FORMAT, LEASE_FORMAT],
        now_ref - dt.timedelta(days=1),
        now_ref + dt.timedelta(days=90),
    )

    # Hybrid schemaVersion 2 license signed by owner_offline
    hybrid_lic_id = "HISN-2026-HYB000000001"
    hybrid_v2_payload = {
        "schemaVersion": 2,
        "productId": product_id,
        "productName": "HISN Test Product",
        "publisher": "Ahmad Ibrahim",
        "licenseId": hybrid_lic_id,
        "licenseType": "Perpetual",
        "hwidVersion": "v1",
        "hwidMatchPolicy": "anchored_v1",
        "hwidHash": base_hash,
        "hwidComponents": base_comp,
        "issuedAtUtc": core.format_utc(now_ref),
        "notBeforeUtc": core.format_utc(now_ref - dt.timedelta(minutes=15)),
        "expiresAtUtc": None,
        "features": ["Full"],
        "customer": {"name": "Hybrid Customer"},
        "onlinePolicy": {
            "mode": "hybrid_check",
            "checkIntervalDays": 30,
            "graceDays": 30,
            "requireInitialActivation": False,
            "apiBaseUrlOverride": None,
        },
    }
    hybrid_v2_env, _ = core.issue_license(root_priv, hybrid_v2_payload)

    # Server key illegally attempting to sign HISN-LIC-V1 (must fail against root_pub!)
    forged_lic_by_server, _ = core.issue_license(srv_priv, {**hybrid_v2_payload, "schemaVersion": 1})

    nonce = "LeaseNonce_ABCDEF0123456789"
    hybrid_lease_payload = {
        "schemaVersion": 1,
        "leaseId": "LSE-2026-00000001",
        "activationId": "ACT-2026-00000001",
        "entitlementId": "ENT-2026-00000001",
        "licenseId": hybrid_lic_id,
        "productId": product_id,
        "planId": "pro-hybrid",
        "licenseMode": "Hybrid",
        "hwidVersion": "v1",
        "hwidMatchPolicy": "anchored_v1",
        "hwidComponents": base_comp,
        "features": ["Full"],
        "edition": "Pro",
        "issuedAtUtc": core.format_utc(now_ref),
        "notBeforeUtc": core.format_utc(now_ref - dt.timedelta(minutes=15)),
        "leaseExpiresAtUtc": core.format_utc(now_ref + dt.timedelta(days=30)),
        "graceEndsAtUtc": core.format_utc(now_ref + dt.timedelta(days=60)),
        "subscriptionEndsAtUtc": None,
        "revocationSeq": 10,
        "nonce": nonce,
        "minAppVersion": "1.0.0",
    }
    hybrid_lease = issue_lease(srv_priv, srv_cert, hybrid_lease_payload)

    sub_lease_payload = {
        **hybrid_lease_payload,
        "leaseId": "LSE-2026-00000002",
        "licenseId": None,
        "planId": "pro-monthly",
        "licenseMode": "Subscription",
        "leaseExpiresAtUtc": core.format_utc(now_ref + dt.timedelta(days=7)),
        "graceEndsAtUtc": core.format_utc(now_ref + dt.timedelta(days=14)),
        "subscriptionEndsAtUtc": core.format_utc(now_ref + dt.timedelta(days=30)),
    }
    sub_lease = issue_lease(srv_priv, srv_cert, sub_lease_payload)

    rev_bundle_seq10 = issue_revocation_bundle(srv_priv, srv_cert, {
        "schemaVersion": 1,
        "seq": 10,
        "mode": "snapshot",
        "baseSeq": 0,
        "issuedAtUtc": core.format_utc(now_ref),
        "expiresAtUtc": core.format_utc(now_ref + dt.timedelta(days=14)),
        "entries": [
            {"targetType": "licenseId", "targetId": "REVOKED-LIC-999999", "reason": "refunded", "revokedAtUtc": core.format_utc(now_ref - dt.timedelta(hours=1))}
        ],
    })

    deny_nonce = "DenyNonce_ABCDEF0123456789"
    valid_deny = issue_deny(srv_priv, srv_cert, {
        "schemaVersion": 1,
        "activationId": "ACT-2026-00000001",
        "licenseId": hybrid_lic_id,
        "reason": "refunded",
        "nonce": deny_nonce,
        "issuedAtUtc": core.format_utc(now_ref),
    })

    pop_ts = core.format_utc(now_ref)
    pop_nonce = "PopNonce_0123456789ABCDEF"
    pop_path = "/v1/leases/refresh/?b=2&a=1"
    pop_body = b'{"activationId":"ACT-2026-00000001"}'
    pop_sig = sign_pop_request(dev_priv, "POST", pop_path, "ACT-2026-00000001", pop_ts, pop_nonce, pop_body)
    pop_del_sig = sign_pop_request(dev_priv, "DELETE", "/v1/activations/ACT-2026-00000001/", "ACT-2026-00000001", pop_ts, "PopDelNonce_1234567890", b"")

    out = {
        "WARNING": "TEST-ONLY ONLINE O1 GOLDEN VECTORS — DO NOT USE IN PRODUCTION",
        "schemaVersion": 1,
        "evaluationNowUtc": core.format_utc(now_ref),
        "productId": product_id,
        "rootPublicKeyPem": core.export_public_pem(root_pub).decode("ascii"),
        "serverKey": {
            "kid": core.compute_kid(srv_pub),
            "publicKeyPem": core.export_public_pem(srv_pub).decode("ascii"),
        },
        "devicePopKey": {
            "kid": core.compute_kid(dev_pub),
            "publicKeyPem": core.export_public_pem(dev_pub).decode("ascii"),
        },
        "validServerKeyCert": srv_cert,
        "illegalPurposeKeyCert": illegal_cert,
        "hybridSchemaV2License": hybrid_v2_env,
        "forgedLicenseByServerKey": forged_lic_by_server,
        "validHybridLease": hybrid_lease,
        "validSubscriptionLease": sub_lease,
        "expectedLeaseNonce": nonce,
        "expectedHybridLicenseId": hybrid_lic_id,
        "validRevocationBundleSeq10": rev_bundle_seq10,
        "validSignedDenial": valid_deny,
        "expectedDenyNonce": deny_nonce,
        "popVectors": {
            "postRefresh": {
                "method": "POST",
                "rawPathAndQuery": pop_path,
                "expectedCanonicalPath": "/v1/leases/refresh?a=1&b=2",
                "activationId": "ACT-2026-00000001",
                "timestampUtc": pop_ts,
                "nonce": pop_nonce,
                "bodyUtf8": pop_body.decode("utf-8"),
                "expectedSigningInput": build_pop_signing_input("POST", pop_path, "ACT-2026-00000001", pop_ts, pop_nonce, pop_body).decode("utf-8"),
                "signature": pop_sig,
            },
            "deleteEmptyBody": {
                "method": "DELETE",
                "rawPathAndQuery": "/v1/activations/ACT-2026-00000001/",
                "expectedCanonicalPath": "/v1/activations/ACT-2026-00000001",
                "activationId": "ACT-2026-00000001",
                "timestampUtc": pop_ts,
                "nonce": "PopDelNonce_1234567890",
                "expectedEmptyBodySha256": EMPTY_BODY_SHA256,
                "signature": pop_del_sig,
            },
        },
    }
    (out_dir / "online_v1_vectors.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "generate-online-vectors":
        target = pathlib.Path(sys.argv[2]) if len(sys.argv) >= 3 else pathlib.Path(__file__).resolve().parent.parent / "test-vectors"
        generate_online_o1_vectors(target)
        print(f"Generated HISN Online O1 golden vectors in: {target / 'online_v1_vectors.json'}")
        raise SystemExit(0)
    print("Usage: python hisn_online_ref.py generate-online-vectors [out_dir]")
    raise SystemExit(1)
