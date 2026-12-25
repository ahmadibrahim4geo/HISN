#!/usr/bin/env python3
"""
HISN v1 Reference Cryptographic Engine & Golden Test-Vector Generator.

Spec alignment (HISN Master Plan v2.1):
- Algorithm: RSA-PSS-SHA256 with MGF1-SHA256 and mandatory saltLength = 32
- Encoding: Unpadded Base64Url; whitespace stripped from compact paste codes
- kid: First 16 lowercase hex chars of SHA-256(SubjectPublicKeyInfo DER)
- License envelope: HISN-LIC-V1 / compact HISN1.RP256.<kid>.<payloadB64>.<sig>
- Signing input (license): UTF8("HISN-LIC-V1|" + alg + "|" + kid + "|" + payloadB64)
- Activation request: HISNREQ1.<payloadB64>.<check8hex>
- Clock unlock: HISNU1.RP256.<kid>.<payloadB64>.<sig>
- Signing input (unlock): UTF8("HISN-UNLOCK-V1|" + alg + "|" + kid + "|" + payloadB64)
- HWID v1: 4 OEM-filtered signals (a, b, c, d), anchored_v1 (default) or strict
- Vault v1: HISNVLT1 header + PBKDF2-SHA256 (>=600,000) + AES-256-GCM with AAD
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import struct
import sys
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

LICENSE_FORMAT = "HISN-LIC-V1"
UNLOCK_FORMAT = "HISN-UNLOCK-V1"
ALG_RSAPSS_SHA256 = "RSAPSS-SHA256"
COMPACT_ALG_CODE = "RP256"
PSS_SALT_LENGTH = 32
VAULT_MAGIC = b"HISNVLT1"
MIN_PBKDF2_ITERATIONS = 600_000

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_KID_RE = re.compile(r"^[0-9a-f]{16}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

OEM_PLACEHOLDERS = frozenset({
    "",
    "default string",
    "to be filled by o.e.m.",
    "to be filled by oem",
    "none",
    "n/a",
    "na",
    "not applicable",
    "not specified",
    "unknown",
    "system serial number",
    "base board serial number",
    "baseboard serial number",
    "chassis serial number",
    "system product name",
    "0",
    "00000000",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "11111111-1111-1111-1111-111111111111",
    "03000200-0400-0500-0006-000700080009",
    "123456789",
    "0123456789",
})


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token or not _B64URL_RE.match(token):
        raise ValueError("Invalid unpadded Base64Url token")
    pad = "=" * ((4 - len(token) % 4) % 4)
    return base64.urlsafe_b64decode(token + pad)


def parse_utc(iso_str: str) -> dt.datetime:
    if not isinstance(iso_str, str) or not iso_str:
        raise ValueError("Empty timestamp")
    normalized = iso_str[:-1] + "+00:00" if iso_str.endswith("Z") else iso_str
    parsed = dt.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include UTC timezone")
    return parsed.astimezone(dt.timezone.utc)


def format_utc(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_rsa_keypair(key_bits: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    if key_bits not in (2048, 4096):
        raise ValueError("key_bits must be 2048 or 4096")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    return priv, priv.public_key()


def export_private_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def export_public_pem(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def export_public_spki_der(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_pem(pem_bytes: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Expected RSA private key")
    return key


def load_public_pem(pem_bytes: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Expected RSA public key")
    return key


def compute_kid(public_key: rsa.RSAPublicKey) -> str:
    spki_der = export_public_spki_der(public_key)
    return hashlib.sha256(spki_der).hexdigest()[:16]


def compute_spki_sha256(public_key: rsa.RSAPublicKey) -> str:
    return hashlib.sha256(export_public_spki_der(public_key)).hexdigest()


def license_signing_input(alg: str, kid: str, payload_b64: str) -> bytes:
    return f"{LICENSE_FORMAT}|{alg}|{kid}|{payload_b64}".encode("utf-8")


def unlock_signing_input(alg: str, kid: str, payload_b64: str) -> bytes:
    return f"{UNLOCK_FORMAT}|{alg}|{kid}|{payload_b64}".encode("utf-8")


def sign_rsa_pss(
    private_key: rsa.RSAPrivateKey,
    message: bytes,
    salt_length: int = PSS_SALT_LENGTH,
) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length),
        hashes.SHA256(),
    )


def verify_rsa_pss(
    public_key: rsa.RSAPublicKey,
    message: bytes,
    signature: bytes,
    salt_length: int = PSS_SALT_LENGTH,
) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


# --- HWID v1 ---

def normalize_hwid_signal(raw: str | None) -> str | None:
    if raw is None or not isinstance(raw, str):
        return None
    collapsed = " ".join(raw.strip().split())
    if not collapsed:
        return None
    low = collapsed.lower()
    if low in OEM_PLACEHOLDERS:
        return None
    alnum_only = re.sub(r"[^a-z0-9]", "", low)
    if len(alnum_only) < 4:
        return None
    if len(set(alnum_only)) == 1:
        return None
    return collapsed.upper()


def hash_hwid_component(product_id: str, slot: str, raw_value: str | None) -> str | None:
    if slot not in ("a", "b", "c", "d"):
        raise ValueError(f"Invalid HWID slot: {slot}")
    normalized = normalize_hwid_signal(raw_value)
    if normalized is None:
        return None
    material = f"HISN-HWID-V1|{product_id}|{slot}|{normalized}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def build_hwid_profile(product_id: str, raw_signals: dict[str, str | None]) -> dict[str, Any]:
    components = {
        slot: hash_hwid_component(product_id, slot, raw_signals.get(slot))
        for slot in ("a", "b", "c", "d")
    }
    available = sum(1 for v in components.values() if v is not None)
    composite_input = (
        f"HISN-HWID-V1|{product_id}|composite|"
        f"{components['a'] or ''}|{components['b'] or ''}|"
        f"{components['c'] or ''}|{components['d'] or ''}"
    ).encode("utf-8")
    hwid_hash = hashlib.sha256(composite_input).hexdigest()
    display_code = (
        f"HISN-V1-{hwid_hash[0:4].upper()}-{hwid_hash[4:8].upper()}-"
        f"{hwid_hash[8:12].upper()}-{hwid_hash[12:16].upper()}"
    )
    return {
        "hwidVersion": "v1",
        "components": components,
        "availableCount": available,
        "hwidHash": hwid_hash,
        "displayCode": display_code,
    }


def _ct_eq(a: str | None, b: str | None) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    if not (_SHA256_HEX_RE.match(a) and _SHA256_HEX_RE.match(b)):
        return False
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def match_hwid(
    issued_components: dict[str, str | None],
    current_components: dict[str, str | None],
    policy: str = "anchored_v1",
) -> tuple[bool, str]:
    if not isinstance(issued_components, dict) or not isinstance(current_components, dict):
        return False, "MalformedHwid"
    if set(issued_components.keys()) - {"a", "b", "c", "d"}:
        return False, "MalformedHwid"

    valid_issued = {
        k: issued_components.get(k)
        for k in ("a", "b", "c", "d")
        if isinstance(issued_components.get(k), str) and _SHA256_HEX_RE.match(issued_components[k])
    }
    if len(valid_issued) < 3:
        return False, "InsufficientHwidSignals"

    if policy == "strict":
        if len(valid_issued) != 4:
            return False, "InsufficientHwidSignals"
        if all(_ct_eq(valid_issued.get(k), current_components.get(k)) for k in ("a", "b", "c", "d")):
            return True, "MatchedStrict"
        return False, "MachineMismatch"

    if policy == "anchored_v1":
        m_a = _ct_eq(valid_issued.get("a"), current_components.get("a"))
        m_b = _ct_eq(valid_issued.get("b"), current_components.get("b"))
        m_c = _ct_eq(valid_issued.get("c"), current_components.get("c"))
        m_d = _ct_eq(valid_issued.get("d"), current_components.get("d"))

        if "a" not in valid_issued:
            if m_b and m_c and m_d:
                return True, "MatchedNoAnchorBCD"
            return False, "MachineMismatch"

        if m_a and (int(m_b) + int(m_c) + int(m_d) >= 1):
            return True, "MatchedAnchored"
        if m_b and m_c and m_d:
            return True, "MatchedBoardSwapBCD"
        return False, "MachineMismatch"

    return False, "UnsupportedHwidPolicy"


# --- License Issuance & Verification ---

def issue_license(
    private_key: rsa.RSAPrivateKey,
    payload: dict[str, Any],
    salt_length: int = PSS_SALT_LENGTH,
) -> tuple[dict[str, str], str]:
    kid = compute_kid(private_key.public_key())
    payload_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload_b64 = b64url_encode(payload_bytes)
    msg = license_signing_input(ALG_RSAPSS_SHA256, kid, payload_b64)
    sig_b64 = b64url_encode(sign_rsa_pss(private_key, msg, salt_length=salt_length))
    envelope = {
        "format": LICENSE_FORMAT,
        "alg": ALG_RSAPSS_SHA256,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
    }
    compact = f"HISN1.{COMPACT_ALG_CODE}.{kid}.{payload_b64}.{sig_b64}"
    return envelope, compact


def parse_license_input(raw_text: str) -> dict[str, str]:
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("Empty license input")
    trimmed = raw_text.strip()
    if trimmed.startswith("{"):
        parsed = json.loads(trimmed)
        if not isinstance(parsed, dict):
            raise ValueError("License JSON must be an object")
        expected_keys = {"format", "alg", "kid", "payloadB64", "signature"}
        if set(parsed.keys()) != expected_keys:
            raise ValueError("Envelope keys mismatch")
        return parsed

    cleaned = re.sub(r"\s+", "", trimmed)
    parts = cleaned.split(".")
    if len(parts) != 5 or parts[0] != "HISN1":
        raise ValueError("Invalid compact HISN1 format")
    _, alg_code, kid, payload_b64, sig_b64 = parts
    if alg_code == COMPACT_ALG_CODE:
        alg = ALG_RSAPSS_SHA256
    else:
        alg = alg_code
    return {
        "format": LICENSE_FORMAT,
        "alg": alg,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
    }


def _compare_semver(current: str, minimum: str) -> int:
    def _parts(v: str) -> tuple[int, ...]:
        nums = [int(x) for x in v.split(".")]
        while len(nums) < 3:
            nums.append(0)
        return tuple(nums[:3])
    c, m = _parts(current), _parts(minimum)
    return (c > m) - (c < m)


def verify_license(
    raw_input: str | dict[str, Any],
    public_key: rsa.RSAPublicKey | None,
    expected_product_id: str,
    current_hwid_components: dict[str, str | None],
    now_utc: dt.datetime,
    app_version: str = "1.0.0",
    revoked_kids: set[str] | None = None,
    revoked_license_ids: set[str] | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    if public_key is None:
        return False, "MissingPublicKey", None

    try:
        envelope = raw_input if isinstance(raw_input, dict) else parse_license_input(raw_input)
    except Exception:
        return False, "MalformedEnvelope", None

    if envelope.get("format") != LICENSE_FORMAT:
        return False, "UnsupportedFormat", None

    alg = envelope.get("alg")
    if alg != ALG_RSAPSS_SHA256:
        return False, "AlgorithmMismatch", None

    kid = envelope.get("kid", "")
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        return False, "InvalidKid", None

    expected_kid = compute_kid(public_key)
    if revoked_kids and kid in revoked_kids:
        return False, "KeyRevoked", None
    if not hmac.compare_digest(kid.encode("ascii"), expected_kid.encode("ascii")):
        return False, "KeyMismatch", None

    payload_b64 = envelope.get("payloadB64", "")
    sig_b64 = envelope.get("signature", "")
    try:
        payload_bytes = b64url_decode(payload_b64)
        sig_bytes = b64url_decode(sig_b64)
    except Exception:
        return False, "MalformedEncoding", None

    msg = license_signing_input(alg, kid, payload_b64)
    if not verify_rsa_pss(public_key, msg, sig_bytes, salt_length=PSS_SALT_LENGTH):
        return False, "InvalidSignature", None

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, "MalformedPayload", None

    if not isinstance(payload, dict):
        return False, "MalformedPayload", None
    if payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    if payload.get("productId") != expected_product_id:
        return False, "ProductMismatch", None

    lic_id = payload.get("licenseId")
    if not isinstance(lic_id, str) or len(lic_id) < 8:
        return False, "MalformedPayload", None
    if revoked_license_ids and lic_id in revoked_license_ids:
        return False, "LicenseRevoked", None

    if payload.get("hwidVersion") != "v1":
        return False, "UnsupportedHwidVersion", None

    ok_hw, hw_status = match_hwid(
        payload.get("hwidComponents"),
        current_hwid_components,
        policy=payload.get("hwidMatchPolicy", ""),
    )
    if not ok_hw:
        return False, hw_status, None

    try:
        not_before = parse_utc(payload["notBeforeUtc"])
        parse_utc(payload["issuedAtUtc"])
    except Exception:
        return False, "MalformedTimestamp", None

    now_norm = now_utc.astimezone(dt.timezone.utc)
    if now_norm < not_before:
        return False, "NotYetValid", None

    lic_type = payload.get("licenseType")
    expires_raw = payload.get("expiresAtUtc")
    if lic_type == "Perpetual":
        if expires_raw is not None:
            return False, "MalformedPayload", None
    elif lic_type in ("TimeLimited", "Trial"):
        if not isinstance(expires_raw, str):
            return False, "MalformedPayload", None
        try:
            expires = parse_utc(expires_raw)
        except Exception:
            return False, "MalformedTimestamp", None
        if now_norm > expires:
            return False, "Expired", None
    else:
        return False, "UnsupportedLicenseType", None

    min_ver = payload.get("minAppVersion")
    if isinstance(min_ver, str) and _compare_semver(app_version, min_ver) < 0:
        return False, "AppVersionTooOld", None

    max_major = payload.get("maxAppMajorVersion")
    if isinstance(max_major, int):
        app_major = int(app_version.split(".")[0])
        if app_major > max_major:
            return False, "AppMajorVersionExceeded", None

    features = payload.get("features")
    if not isinstance(features, list) or len(features) == 0:
        return False, "MalformedPayload", None

    return True, "Activated", payload


# --- Activation Request (HISN-REQ-V1) ---

def create_activation_request(
    product_id: str,
    app_version: str,
    hwid_components: dict[str, str | None],
    nonce: str | None = None,
    created_at_utc: dt.datetime | None = None,
) -> str:
    payload = {
        "schemaVersion": 1,
        "productId": product_id,
        "appVersion": app_version,
        "hwidVersion": "v1",
        "hwidComponents": hwid_components,
        "nonce": nonce or b64url_encode(secrets.token_bytes(18)),
        "createdAtUtc": format_utc(created_at_utc or dt.datetime.now(dt.timezone.utc)),
    }
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    check = hashlib.sha256(payload_b64.encode("ascii")).hexdigest()[:8]
    return f"HISNREQ1.{payload_b64}.{check}"


def parse_activation_request(code: str) -> tuple[bool, str, dict[str, Any] | None]:
    cleaned = re.sub(r"\s+", "", code.strip())
    parts = cleaned.split(".")
    if len(parts) != 3 or parts[0] != "HISNREQ1":
        return False, "MalformedRequest", None
    _, payload_b64, check = parts
    expected_check = hashlib.sha256(payload_b64.encode("ascii")).hexdigest()[:8]
    if not hmac.compare_digest(check.lower().encode("ascii"), expected_check.encode("ascii")):
        return False, "RequestChecksumMismatch", None
    try:
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return False, "MalformedRequestPayload", None
    if payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    return True, "ValidRequest", payload


# --- Clock Unlock Token (HISN-UNLOCK-V1) ---

def create_unlock_token(
    private_key: rsa.RSAPrivateKey,
    license_id: str,
    hwid_components: dict[str, str | None],
    nonce: str,
    issued_at_utc: dt.datetime | None = None,
    salt_length: int = PSS_SALT_LENGTH,
) -> tuple[dict[str, str], str]:
    kid = compute_kid(private_key.public_key())
    payload = {
        "schemaVersion": 1,
        "licenseId": license_id,
        "hwidComponents": hwid_components,
        "nonce": nonce,
        "issuedAtUtc": format_utc(issued_at_utc or dt.datetime.now(dt.timezone.utc)),
    }
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    msg = unlock_signing_input(ALG_RSAPSS_SHA256, kid, payload_b64)
    sig_b64 = b64url_encode(sign_rsa_pss(private_key, msg, salt_length=salt_length))
    env = {
        "format": UNLOCK_FORMAT,
        "alg": ALG_RSAPSS_SHA256,
        "kid": kid,
        "payloadB64": payload_b64,
        "signature": sig_b64,
    }
    compact = f"HISNU1.{COMPACT_ALG_CODE}.{kid}.{payload_b64}.{sig_b64}"
    return env, compact


def verify_unlock_token(
    compact_code: str,
    public_key: rsa.RSAPublicKey | None,
    expected_license_id: str,
    current_hwid_components: dict[str, str | None],
    expected_nonce: str,
    consumed_nonces: set[str],
    hwid_policy: str = "anchored_v1",
) -> tuple[bool, str, dict[str, Any] | None]:
    if public_key is None:
        return False, "MissingPublicKey", None
    cleaned = re.sub(r"\s+", "", compact_code.strip())
    parts = cleaned.split(".")
    if len(parts) != 5 or parts[0] != "HISNU1":
        return False, "MalformedUnlockToken", None
    _, alg_code, kid, payload_b64, sig_b64 = parts
    if alg_code != COMPACT_ALG_CODE:
        return False, "AlgorithmMismatch", None
    expected_kid = compute_kid(public_key)
    if not hmac.compare_digest(kid.encode("ascii"), expected_kid.encode("ascii")):
        return False, "KeyMismatch", None
    try:
        payload_bytes = b64url_decode(payload_b64)
        sig_bytes = b64url_decode(sig_b64)
    except Exception:
        return False, "MalformedEncoding", None

    msg = unlock_signing_input(ALG_RSAPSS_SHA256, kid, payload_b64)
    if not verify_rsa_pss(public_key, msg, sig_bytes, salt_length=PSS_SALT_LENGTH):
        return False, "InvalidSignature", None

    payload = json.loads(payload_bytes.decode("utf-8"))
    if payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    if payload.get("licenseId") != expected_license_id:
        return False, "LicenseIdMismatch", None

    nonce = payload.get("nonce", "")
    if nonce in consumed_nonces:
        return False, "UnlockNonceAlreadyConsumed", None
    if not hmac.compare_digest(nonce.encode("utf-8"), expected_nonce.encode("utf-8")):
        return False, "UnlockNonceMismatch", None

    ok_hw, hw_status = match_hwid(payload.get("hwidComponents"), current_hwid_components, policy=hwid_policy)
    if not ok_hw:
        return False, hw_status, None

    consumed_nonces.add(nonce)
    return True, "ClockUnlocked", payload


# --- Encrypted Vault (HISN-VAULT-V1: PBKDF2-SHA256 + AES-256-GCM) ---

def encrypt_vault_aes_gcm(
    private_key_pem: bytes,
    password: str,
    iterations: int = MIN_PBKDF2_ITERATIONS,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> bytes:
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(f"PBKDF2 iterations must be >= {MIN_PBKDF2_ITERATIONS}")
    if not password:
        raise ValueError("Vault password cannot be empty")
    salt_b = salt if salt is not None else os.urandom(16)
    nonce_b = nonce if nonce is not None else os.urandom(12)
    if len(salt_b) < 16 or len(nonce_b) != 12:
        raise ValueError("Invalid salt or nonce length")

    header = VAULT_MAGIC + struct.pack(">I", iterations) + salt_b
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt_b, iterations=iterations)
    key = kdf.derive(password.encode("utf-8"))
    ct = AESGCM(key).encrypt(nonce_b, private_key_pem, header)
    return header + nonce_b + ct


def decrypt_vault_aes_gcm(blob: bytes, password: str) -> bytes:
    if len(blob) < 8 + 4 + 16 + 12 + 16:
        raise ValueError("Vault blob too short")
    if blob[:8] != VAULT_MAGIC:
        raise ValueError("Invalid HISN vault magic header")
    iterations = struct.unpack(">I", blob[8:12])[0]
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError("Vault PBKDF2 iterations below minimum security floor")
    salt_b = blob[12:28]
    nonce_b = blob[28:40]
    ct = blob[40:]
    header = blob[:28]
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt_b, iterations=iterations)
    key = kdf.derive(password.encode("utf-8"))
    return AESGCM(key).decrypt(nonce_b, ct, header)


# --- Golden Test-Vector Generator ---

def generate_golden_test_vectors(out_dir: pathlib.Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    primary_priv, primary_pub = generate_rsa_keypair(2048)
    wrong_priv, wrong_pub = generate_rsa_keypair(2048)

    primary_kid = compute_kid(primary_pub)
    wrong_kid = compute_kid(wrong_pub)

    test_keys = {
        "WARNING": "TEST-ONLY KEYS FOR CROSS-LANGUAGE INTEROPERABILITY — NEVER USE IN PRODUCTION",
        "primary": {
            "kid": primary_kid,
            "alg": ALG_RSAPSS_SHA256,
            "pssSaltLength": PSS_SALT_LENGTH,
            "keyBits": 2048,
            "publicKeySpkiSha256": compute_spki_sha256(primary_pub),
            "publicKeySpkiDerB64": b64url_encode(export_public_spki_der(primary_pub)),
            "publicKeyPem": export_public_pem(primary_pub).decode("ascii"),
            "privateKeyPem": export_private_pem(primary_priv).decode("ascii"),
        },
        "secondaryWrongKey": {
            "kid": wrong_kid,
            "alg": ALG_RSAPSS_SHA256,
            "pssSaltLength": PSS_SALT_LENGTH,
            "keyBits": 2048,
            "publicKeySpkiSha256": compute_spki_sha256(wrong_pub),
            "publicKeyPem": export_public_pem(wrong_pub).decode("ascii"),
            "privateKeyPem": export_private_pem(wrong_priv).decode("ascii"),
        },
    }
    (out_dir / "test_keys_DO_NOT_USE_IN_PROD.json").write_text(
        json.dumps(test_keys, indent=2) + "\n", encoding="utf-8"
    )

    # HWID Golden Cases
    product_id = "HISN.TestProduct"
    base_raw = {
        "a": "  4c4c4544-0053-4210-8038-b5c04f583233  ",
        "b": "d8f1a2c3-4b5e-6789-abcd-ef0123456789",
        "c": "BFEBFBFF000906EA",
        "d": "S5P2NJ0R401234X",
    }
    base_profile = build_hwid_profile(product_id, base_raw)
    base_comp = base_profile["components"]

    no_anchor_raw = {
        "a": "To Be Filled By O.E.M.",
        "b": base_raw["b"],
        "c": base_raw["c"],
        "d": base_raw["d"],
    }
    no_anchor_profile = build_hwid_profile(product_id, no_anchor_raw)

    disk_swapped = build_hwid_profile(product_id, {**base_raw, "d": "NEW_NVME_SERIAL_998877"})["components"]
    os_reinstalled = build_hwid_profile(product_id, {**base_raw, "b": "11112222-3333-4444-5555-666677778888"})["components"]
    board_swapped = build_hwid_profile(product_id, {**base_raw, "a": "99998888-7777-6666-5555-444433332222"})["components"]
    two_swapped = build_hwid_profile(product_id, {**base_raw, "b": "aaaa1111-2222-3333-4444-555566667777", "d": "OTHER_DISK_5555"})["components"]
    only_anchor_matches = build_hwid_profile(product_id, {
        "a": base_raw["a"],
        "b": "aaaa1111-2222-3333-4444-555566667777",
        "c": "DIFFERENT_CPU_ID",
        "d": "OTHER_DISK_5555",
    })["components"]
    different_pc = build_hwid_profile(product_id, {
        "a": "99998888-7777-6666-5555-444433332222",
        "b": "aaaa1111-2222-3333-4444-555566667777",
        "c": "DIFFERENT_CPU_ID",
        "d": "OTHER_DISK_5555",
    })["components"]

    hwid_cases = {
        "schemaVersion": 1,
        "productId": product_id,
        "normalizationCases": [
            {"raw": "  abc-123  def  ", "expectedNormalized": "ABC-123 DEF"},
            {"raw": "Default string", "expectedNormalized": None},
            {"raw": "To Be Filled By O.E.M.", "expectedNormalized": None},
            {"raw": "00000000-0000-0000-0000-000000000000", "expectedNormalized": None},
            {"raw": "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "expectedNormalized": None},
            {"raw": "00000000", "expectedNormalized": None},
            {"raw": "111", "expectedNormalized": None},
            {"raw": "None", "expectedNormalized": None},
            {"raw": "S5P2NJ0R401234X", "expectedNormalized": "S5P2NJ0R401234X"},
        ],
        "referenceProfiles": {
            "full4": {"raw": base_raw, **base_profile},
            "noAnchorOEM": {"raw": no_anchor_raw, **no_anchor_profile},
        },
        "matchCases": [
            {"id": "HW-01", "description": "Exact match all 4 (anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": base_comp, "expectedMatch": True, "expectedStatus": "MatchedAnchored"},
            {"id": "HW-02", "description": "Disk replaced (a+b+c match, anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": disk_swapped, "expectedMatch": True, "expectedStatus": "MatchedAnchored"},
            {"id": "HW-03", "description": "Windows reinstalled (a+c+d match, anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": os_reinstalled, "expectedMatch": True, "expectedStatus": "MatchedAnchored"},
            {"id": "HW-04", "description": "Motherboard replaced (b+c+d match, anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": board_swapped, "expectedMatch": True, "expectedStatus": "MatchedBoardSwapBCD"},
            {"id": "HW-05", "description": "Anchor + CPU match after OS+disk change (anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": two_swapped, "expectedMatch": True, "expectedStatus": "MatchedAnchored"},
            {"id": "HW-06", "description": "Only anchor matches, b+c+d all differ (anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": only_anchor_matches, "expectedMatch": False, "expectedStatus": "MachineMismatch"},
            {"id": "HW-07", "description": "Completely different PC (anchored_v1)", "policy": "anchored_v1", "issued": base_comp, "current": different_pc, "expectedMatch": False, "expectedStatus": "MachineMismatch"},
            {"id": "HW-08", "description": "No anchor at issuance, b+c+d match (anchored_v1)", "policy": "anchored_v1", "issued": no_anchor_profile["components"], "current": base_comp, "expectedMatch": True, "expectedStatus": "MatchedNoAnchorBCD"},
            {"id": "HW-09", "description": "No anchor at issuance, disk changed -> must fail", "policy": "anchored_v1", "issued": no_anchor_profile["components"], "current": disk_swapped, "expectedMatch": False, "expectedStatus": "MachineMismatch"},
            {"id": "HW-10", "description": "Strict exact 4/4 match", "policy": "strict", "issued": base_comp, "current": base_comp, "expectedMatch": True, "expectedStatus": "MatchedStrict"},
            {"id": "HW-11", "description": "Strict rejects single disk swap", "policy": "strict", "issued": base_comp, "current": disk_swapped, "expectedMatch": False, "expectedStatus": "MachineMismatch"},
            {"id": "HW-12", "description": "Issuance with <3 signals rejected", "policy": "anchored_v1", "issued": {"a": base_comp["a"], "b": base_comp["b"], "c": None, "d": None}, "current": base_comp, "expectedMatch": False, "expectedStatus": "InsufficientHwidSignals"},
        ],
    }
    (out_dir / "hwid_cases.v1.json").write_text(
        json.dumps(hwid_cases, indent=2) + "\n", encoding="utf-8"
    )

    # Valid Envelopes
    now_ref = dt.datetime(2026, 12, 25, 16, 0, 0, tzinfo=dt.timezone.utc)
    issued_str = format_utc(now_ref)
    not_before_str = format_utc(now_ref - dt.timedelta(minutes=15))
    expires_valid_str = format_utc(now_ref + dt.timedelta(days=365))

    perpetual_payload = {
        "schemaVersion": 1,
        "productId": product_id,
        "productName": "HISN Test Product",
        "publisher": "Ahmad Ibrahim",
        "licenseId": "HISN-2026-PERP00000001",
        "licenseType": "Perpetual",
        "hwidVersion": "v1",
        "hwidMatchPolicy": "anchored_v1",
        "hwidHash": base_profile["hwidHash"],
        "hwidComponents": base_comp,
        "issuedAtUtc": issued_str,
        "notBeforeUtc": not_before_str,
        "expiresAtUtc": None,
        "minAppVersion": "1.0.0",
        "maxAppMajorVersion": 2,
        "features": ["Full", "Export"],
        "edition": "Pro",
        "customer": {"name": "Eng. Test Customer", "email": "customer@example.com", "organization": "HISN Labs"},
        "notes": "Standard offline perpetual license",
    }
    perp_env, perp_compact = issue_license(primary_priv, perpetual_payload)

    timelimited_payload = {
        **perpetual_payload,
        "licenseId": "HISN-2026-TIME00000002",
        "licenseType": "TimeLimited",
        "expiresAtUtc": expires_valid_str,
        "notes": "1-year time-limited license",
    }
    time_env, time_compact = issue_license(primary_priv, timelimited_payload)

    strict_trial_payload = {
        **perpetual_payload,
        "licenseId": "HISN-2026-TRIAL0000003",
        "licenseType": "Trial",
        "hwidMatchPolicy": "strict",
        "expiresAtUtc": format_utc(now_ref + dt.timedelta(days=14)),
        "features": ["Basic"],
        "edition": "Trial",
        "futureExtensionField": "ignored-by-v1",
    }
    trial_env, trial_compact = issue_license(primary_priv, strict_trial_payload)

    req_nonce = "ReqNonce_0123456789ABCDEF"
    req_code = create_activation_request(product_id, "1.0.0", base_comp, nonce=req_nonce, created_at_utc=now_ref)
    unlock_env, unlock_compact = create_unlock_token(
        primary_priv, timelimited_payload["licenseId"], base_comp, req_nonce, issued_at_utc=now_ref
    )

    vault_pw = "TestVaultPassword!2026"
    vault_blob = encrypt_vault_aes_gcm(export_private_pem(primary_priv), vault_pw)

    valid_vectors = {
        "schemaVersion": 1,
        "evaluationNowUtc": issued_str,
        "productId": product_id,
        "appVersion": "1.0.0",
        "licenses": [
            {"id": "V-LIC-01", "description": "Perpetual anchored_v1 JSON & compact", "envelope": perp_env, "compact": perp_compact, "expectedLicenseId": perpetual_payload["licenseId"]},
            {"id": "V-LIC-02", "description": "TimeLimited anchored_v1 JSON & compact", "envelope": time_env, "compact": time_compact, "expectedLicenseId": timelimited_payload["licenseId"]},
            {"id": "V-LIC-03", "description": "Trial strict with unknown future field", "envelope": trial_env, "compact": trial_compact, "expectedLicenseId": strict_trial_payload["licenseId"]},
        ],
        "activationRequest": {
            "id": "V-REQ-01",
            "code": req_code,
            "expectedNonce": req_nonce,
        },
        "clockUnlock": {
            "id": "V-UNL-01",
            "envelope": unlock_env,
            "compact": unlock_compact,
            "expectedLicenseId": timelimited_payload["licenseId"],
            "expectedNonce": req_nonce,
        },
        "encryptedVault": {
            "id": "V-VLT-01",
            "password": vault_pw,
            "iterations": MIN_PBKDF2_ITERATIONS,
            "vaultBlobB64": b64url_encode(vault_blob),
            "expectedKid": primary_kid,
        },
    }
    (out_dir / "valid_envelopes.v1.json").write_text(
        json.dumps(valid_vectors, indent=2) + "\n", encoding="utf-8"
    )

    # Invalid Envelopes (all mandatory negative cases)
    # 1. Tampered payload (notes modified)
    tampered_notes_payload = {**perpetual_payload, "notes": "TAMPERED NOTES"}
    tampered_notes_b64 = b64url_encode(json.dumps(tampered_notes_payload, separators=(",", ":")).encode("utf-8"))
    inv_tampered_notes = {**perp_env, "payloadB64": tampered_notes_b64}

    # 2. Algorithm substitution
    inv_alg = {**perp_env, "alg": "RSAPKCS1-SHA256"}

    # 3. Kid mismatch (signed with wrong key)
    inv_wrong_key_env, _ = issue_license(wrong_priv, perpetual_payload)

    # 4. Wrong PSS salt length (64 instead of mandatory 32!)
    inv_salt64_env, _ = issue_license(primary_priv, perpetual_payload, salt_length=64)

    # 5. PKCS#1 v1.5 signature instead of PSS
    p_b64 = perp_env["payloadB64"]
    pkcs1_sig = primary_priv.sign(
        license_signing_input(ALG_RSAPSS_SHA256, primary_kid, p_b64),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    inv_pkcs1 = {**perp_env, "signature": b64url_encode(pkcs1_sig)}

    # 6. Padded Base64Url
    inv_padded = {**perp_env, "payloadB64": perp_env["payloadB64"] + "="}

    # 7. schemaVersion = 2 rejected fail-closed by v1 verifier
    inv_v2_env, _ = issue_license(primary_priv, {**perpetual_payload, "schemaVersion": 2})

    # 8. Product mismatch
    inv_prod_env, _ = issue_license(primary_priv, {**perpetual_payload, "productId": "OtherProduct"})

    # 9. Expired TimeLimited
    inv_expired_env, _ = issue_license(primary_priv, {
        **timelimited_payload,
        "expiresAtUtc": format_utc(now_ref - dt.timedelta(minutes=1)),
    })

    # 10. NotYetValid (notBeforeUtc in future)
    inv_notyet_env, _ = issue_license(primary_priv, {
        **perpetual_payload,
        "notBeforeUtc": format_utc(now_ref + dt.timedelta(hours=2)),
    })

    # 11. Machine mismatch
    inv_machine_env, _ = issue_license(primary_priv, {
        **perpetual_payload,
        "hwidComponents": different_pc,
    })

    # 12. <3 HWID signals at issuance
    inv_insuff_env, _ = issue_license(primary_priv, {
        **perpetual_payload,
        "hwidComponents": {"a": base_comp["a"], "b": base_comp["b"], "c": None, "d": None},
    })

    # 13. Revoked kid / revoked licenseId (valid signature, checked against revocation list)
    inv_revoked_env = perp_env

    # 14. App version downgrade / major version exceeded
    inv_minver_env, _ = issue_license(primary_priv, {**perpetual_payload, "minAppVersion": "2.0.0"})

    invalid_vectors = {
        "schemaVersion": 1,
        "evaluationNowUtc": issued_str,
        "productId": product_id,
        "appVersion": "1.0.0",
        "cases": [
            {"id": "INV-01", "description": "Tampered payload notes field", "envelope": inv_tampered_notes, "expectedStatus": "InvalidSignature"},
            {"id": "INV-02", "description": "Algorithm substitution (alg mismatch)", "envelope": inv_alg, "expectedStatus": "AlgorithmMismatch"},
            {"id": "INV-03", "description": "Signed with wrong private key (kid mismatch)", "envelope": inv_wrong_key_env, "expectedStatus": "KeyMismatch"},
            {"id": "INV-04", "description": "Signed with RSA-PSS saltLength=64 instead of mandatory 32", "envelope": inv_salt64_env, "expectedStatus": "InvalidSignature"},
            {"id": "INV-05", "description": "Signed with PKCS#1 v1.5 instead of RSA-PSS", "envelope": inv_pkcs1, "expectedStatus": "InvalidSignature"},
            {"id": "INV-06", "description": "Padded Base64Url token rejected", "envelope": inv_padded, "expectedStatus": "MalformedEncoding"},
            {"id": "INV-07", "description": "Unknown schemaVersion=2 rejected fail-closed by v1", "envelope": inv_v2_env, "expectedStatus": "UnsupportedSchemaVersion"},
            {"id": "INV-08", "description": "ProductId mismatch", "envelope": inv_prod_env, "expectedStatus": "ProductMismatch"},
            {"id": "INV-09", "description": "Expired TimeLimited license", "envelope": inv_expired_env, "expectedStatus": "Expired"},
            {"id": "INV-10", "description": "NotYetValid (notBeforeUtc in future)", "envelope": inv_notyet_env, "expectedStatus": "NotYetValid"},
            {"id": "INV-11", "description": "Different machine HWID", "envelope": inv_machine_env, "expectedStatus": "MachineMismatch"},
            {"id": "INV-12", "description": "Fewer than 3 HWID signals at issuance", "envelope": inv_insuff_env, "expectedStatus": "InsufficientHwidSignals"},
            {"id": "INV-13", "description": "Revoked licenseId rejected", "envelope": inv_revoked_env, "revokedLicenseIds": [perpetual_payload["licenseId"]], "expectedStatus": "LicenseRevoked"},
            {"id": "INV-14", "description": "Revoked kid rejected", "envelope": inv_revoked_env, "revokedKids": [primary_kid], "expectedStatus": "KeyRevoked"},
            {"id": "INV-15", "description": "App version below minAppVersion", "envelope": inv_minver_env, "expectedStatus": "AppVersionTooOld"},
        ],
        "corruptedRequestCode": req_code[:-1] + ("0" if req_code[-1] != "0" else "1"),
    }
    (out_dir / "invalid_envelopes.v1.json").write_text(
        json.dumps(invalid_vectors, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "generate-vectors":
        out = pathlib.Path(sys.argv[2]) if len(sys.argv) >= 3 else pathlib.Path(__file__).resolve().parent.parent / "test-vectors"
        generate_golden_test_vectors(out)
        print(f"Generated HISN v1 golden test vectors in: {out}")
        return 0
    print("Usage: python hisn_crypto_ref.py generate-vectors [out_dir]")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
