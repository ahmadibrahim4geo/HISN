"""
HISN v1 Production Licensing Template for Python (Desktop / QGIS / CLI).

Drop-in client module implementing:
- RSA-PSS-SHA256 (MGF1-SHA256, mandatory saltLength=32) via `cryptography`
- Single parser for HISN-LIC-V1 JSON & HISN1.RP256.<kid>.<payloadB64>.<sig>
- 4-signal OEM-filtered HISN-HWID-V1 (anchored_v1 default / strict)
- Immutable VerifiedLicense + lightweight validate_now() service-layer gate
- DualStoreClockGuard (atomic primary + shadow file with HMAC integrity)
- Fail-Closed behavior on missing public key or tampered state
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
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

LICENSE_FORMAT = "HISN-LIC-V1"
UNLOCK_FORMAT = "HISN-UNLOCK-V1"
ALG_RSAPSS_SHA256 = "RSAPSS-SHA256"
COMPACT_ALG_CODE = "RP256"
PSS_SALT_LENGTH = 32

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_KID_RE = re.compile(r"^[0-9a-f]{16}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

OEM_PLACEHOLDERS = frozenset({
    "", "default string", "to be filled by o.e.m.", "to be filled by oem", "none",
    "n/a", "na", "not applicable", "not specified", "unknown", "system serial number",
    "base board serial number", "baseboard serial number", "chassis serial number",
    "system product name", "0", "00000000", "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff", "11111111-1111-1111-1111-111111111111",
    "03000200-0400-0500-0006-000700080009", "123456789", "0123456789",
})


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token or not _B64URL_RE.match(token):
        raise ValueError("Invalid unpadded Base64Url token")
    pad = "=" * ((4 - len(token) % 4) % 4)
    return base64.urlsafe_b64decode(token + pad)


def _parse_utc(iso: str) -> dt.datetime:
    norm = iso[:-1] + "+00:00" if iso.endswith("Z") else iso
    parsed = dt.datetime.fromisoformat(norm)
    if parsed.tzinfo is None:
        raise ValueError("Missing UTC timezone")
    return parsed.astimezone(dt.timezone.utc)


def normalize_hwid_signal(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    collapsed = " ".join(raw.strip().split())
    if not collapsed:
        return None
    low = collapsed.lower()
    if low in OEM_PLACEHOLDERS:
        return None
    alnum = re.sub(r"[^a-z0-9]", "", low)
    if len(alnum) < 4 or len(set(alnum)) == 1:
        return None
    return collapsed.upper()


def build_hwid_profile(product_id: str, raw_signals: dict[str, str | None]) -> dict[str, Any]:
    comp: dict[str, str | None] = {}
    for slot in ("a", "b", "c", "d"):
        norm = normalize_hwid_signal(raw_signals.get(slot))
        comp[slot] = hashlib.sha256(f"HISN-HWID-V1|{product_id}|{slot}|{norm}".encode("utf-8")).hexdigest() if norm else None
    composite = f"HISN-HWID-V1|{product_id}|composite|{comp['a'] or ''}|{comp['b'] or ''}|{comp['c'] or ''}|{comp['d'] or ''}"
    hwid_hash = hashlib.sha256(composite.encode("utf-8")).hexdigest()
    display = f"HISN-V1-{hwid_hash[0:4].upper()}-{hwid_hash[4:8].upper()}-{hwid_hash[8:12].upper()}-{hwid_hash[12:16].upper()}"
    return {"hwidVersion": "v1", "components": comp, "availableCount": sum(1 for v in comp.values() if v), "hwidHash": hwid_hash, "displayCode": display}


def _ct_hash_eq(a: str | None, b: str | None) -> bool:
    if not (isinstance(a, str) and isinstance(b, str) and _SHA256_RE.match(a) and _SHA256_RE.match(b)):
        return False
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def match_hwid(issued: dict[str, str | None] | None, current: dict[str, str | None] | None, policy: str) -> tuple[bool, str]:
    if not isinstance(issued, dict) or not isinstance(current, dict) or (set(issued.keys()) - {"a", "b", "c", "d"}):
        return False, "MalformedHwid"
    valid_issued = {k: issued.get(k) for k in ("a", "b", "c", "d") if isinstance(issued.get(k), str) and _SHA256_RE.match(issued[k])}
    if len(valid_issued) < 3:
        return False, "InsufficientHwidSignals"
    m = {k: _ct_hash_eq(valid_issued.get(k), current.get(k)) for k in ("a", "b", "c", "d")}
    if policy == "strict":
        if len(valid_issued) != 4:
            return False, "InsufficientHwidSignals"
        return (True, "MatchedStrict") if all(m.values()) else (False, "MachineMismatch")
    if policy == "anchored_v1":
        if "a" not in valid_issued:
            return (True, "MatchedNoAnchorBCD") if (m["b"] and m["c"] and m["d"]) else (False, "MachineMismatch")
        if (m["a"] and (int(m["b"]) + int(m["c"]) + int(m["d"]) >= 1)) or (m["b"] and m["c"] and m["d"]):
            return True, "MatchedAnchored"
        return False, "MachineMismatch"
    return False, "UnsupportedHwidPolicy"


@dataclass(frozen=True)
class VerifiedLicense:
    kid: str
    payload: dict[str, Any]
    issued_at_utc: dt.datetime
    not_before_utc: dt.datetime
    expires_at_utc: dt.datetime | None
    is_perpetual: bool

    def has_feature(self, feature: str) -> bool:
        feats = [str(f).lower() for f in self.payload.get("features", [])]
        return "full" in feats or feature.lower() in feats


class DualStoreClockGuard:
    def __init__(
        self,
        product_id: str,
        primary_path: pathlib.Path,
        shadow_path: pathlib.Path,
        secret_bytes: bytes,
        drift_tolerance_sec: int = 2700,
        min_persist_interval_sec: int = 60,
    ) -> None:
        self._primary = primary_path
        self._shadow = shadow_path
        self._key = hashlib.sha256(f"HISN-CLOCK-V1|{product_id}|".encode("utf-8") + secret_bytes).digest()
        self._tolerance = drift_tolerance_sec
        self._min_persist = min_persist_interval_sec

    def _seal(self, state: dict[str, Any]) -> str:
        b64 = b64url_encode(json.dumps(state, separators=(",", ":")).encode("utf-8"))
        mac = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{mac}"

    def _unseal(self, text: str) -> dict[str, Any] | None:
        parts = text.strip().split(".")
        if len(parts) != 2:
            return None
        exp = hmac.new(self._key, parts[0].encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(parts[1].encode("ascii"), exp.encode("ascii")):
            return None
        try:
            obj = json.loads(b64url_decode(parts[0]).decode("utf-8"))
            return obj if isinstance(obj, dict) and isinstance(obj.get("lastSeenUnix"), int) else None
        except Exception:
            return None

    def _write_atomic(self, target: pathlib.Path, content: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f"{target.name}.{secrets.token_hex(6)}.tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, target)

    def _persist_both(self, state: dict[str, Any]) -> None:
        sealed = self._seal(state)
        self._write_atomic(self._primary, sealed)
        self._write_atomic(self._shadow, sealed)

    def check_and_advance(self, lic: VerifiedLicense, now_utc: dt.datetime) -> bool:
        if lic.is_perpetual and lic.expires_at_utc is None:
            return True
        p_ok, s_ok = self._primary.is_file(), self._shadow.is_file()
        now_unix = int(now_utc.timestamp())
        if not p_ok and not s_ok:
            self._persist_both({"licenseId": lic.payload["licenseId"], "lastSeenUnix": now_unix, "consumedUnlockNonces": []})
            return True
        if p_ok != s_ok:
            return False
        p_st = self._unseal(self._primary.read_text(encoding="utf-8"))
        s_st = self._unseal(self._shadow.read_text(encoding="utf-8"))
        if not p_st or not s_st:
            return False
        max_seen = max(p_st["lastSeenUnix"], s_st["lastSeenUnix"])
        if now_unix + self._tolerance < max_seen:
            return False
        merged = sorted(set(p_st.get("consumedUnlockNonces", [])) | set(s_st.get("consumedUnlockNonces", [])))
        out_of_sync = (
            p_st["lastSeenUnix"] != s_st["lastSeenUnix"]
            or p_st.get("licenseId") != lic.payload["licenseId"]
            or s_st.get("licenseId") != lic.payload["licenseId"]
            or merged != sorted(p_st.get("consumedUnlockNonces", []))
            or merged != sorted(s_st.get("consumedUnlockNonces", []))
        )
        if out_of_sync or now_unix >= max_seen + self._min_persist:
            self._persist_both({"licenseId": lic.payload["licenseId"], "lastSeenUnix": max(max_seen, now_unix), "consumedUnlockNonces": merged})
        return True

    def is_nonce_consumed(self, nonce: str) -> bool:
        for p in (self._primary, self._shadow):
            if p.is_file():
                st = self._unseal(p.read_text(encoding="utf-8"))
                if st and nonce in st.get("consumedUnlockNonces", []):
                    return True
        return False

    def reset_after_unlock(self, license_id: str, nonce: str, now_utc: dt.datetime) -> None:
        existing = {nonce}
        for p in (self._primary, self._shadow):
            if p.is_file():
                st = self._unseal(p.read_text(encoding="utf-8"))
                if st:
                    existing.update(st.get("consumedUnlockNonces", []))
        self._persist_both({"licenseId": license_id, "lastSeenUnix": int(now_utc.timestamp()), "consumedUnlockNonces": sorted(existing)})


class HisnVerifier:
    def __init__(
        self,
        public_key_pem: str,
        expected_product_id: str,
        app_version: str = "1.0.0",
        revoked_kids: set[str] | None = None,
        revoked_license_ids: set[str] | None = None,
    ) -> None:
        self._expected_product_id = expected_product_id
        self._app_version = app_version
        self._revoked_kids = set(revoked_kids or ())
        self._revoked_license_ids = set(revoked_license_ids or ())
        self._pub_key: rsa.RSAPublicKey | None = None
        self._expected_kid = ""
        if public_key_pem and public_key_pem.strip():
            try:
                loaded = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
                if isinstance(loaded, rsa.RSAPublicKey):
                    self._pub_key = loaded
                    spki = loaded.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                    self._expected_kid = hashlib.sha256(spki).hexdigest()[:16]
            except Exception:
                self._pub_key = None
                self._expected_kid = ""

    def verify_license(
        self,
        raw_input: str,
        current_hwid: dict[str, str | None],
        now_utc: dt.datetime,
        clock_guard: DualStoreClockGuard | None = None,
    ) -> tuple[bool, str, VerifiedLicense | None]:
        if self._pub_key is None or not self._expected_kid:
            return False, "MissingPublicKey", None
        try:
            trimmed = raw_input.lstrip("\ufeff").strip()
            if trimmed.startswith("{"):
                env = json.loads(trimmed)
                if not isinstance(env, dict) or set(env.keys()) != {"format", "alg", "kid", "payloadB64", "signature"}:
                    return False, "MalformedEnvelope", None
            else:
                parts = re.sub(r"\s+", "", trimmed).split(".")
                if len(parts) != 5 or parts[0] != "HISN1":
                    return False, "MalformedEnvelope", None
                env = {"format": LICENSE_FORMAT, "alg": ALG_RSAPSS_SHA256 if parts[1] == COMPACT_ALG_CODE else parts[1], "kid": parts[2], "payloadB64": parts[3], "signature": parts[4]}
        except Exception:
            return False, "MalformedEnvelope", None

        if env["format"] != LICENSE_FORMAT:
            return False, "UnsupportedFormat", None
        if env["alg"] != ALG_RSAPSS_SHA256:
            return False, "AlgorithmMismatch", None
        if not isinstance(env["kid"], str) or not _KID_RE.match(env["kid"]):
            return False, "InvalidKid", None
        if env["kid"] in self._revoked_kids:
            return False, "KeyRevoked", None
        if not hmac.compare_digest(env["kid"].encode("ascii"), self._expected_kid.encode("ascii")):
            return False, "KeyMismatch", None
        try:
            payload_bytes = b64url_decode(env["payloadB64"])
            sig_bytes = b64url_decode(env["signature"])
        except Exception:
            return False, "MalformedEncoding", None

        msg = f"{LICENSE_FORMAT}|{env['alg']}|{env['kid']}|{env['payloadB64']}".encode("utf-8")
        try:
            self._pub_key.verify(sig_bytes, msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_LENGTH), hashes.SHA256())
        except InvalidSignature:
            return False, "InvalidSignature", None

        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            return False, "MalformedPayload", None

        if not isinstance(payload, dict):
            return False, "MalformedPayload", None
        if payload.get("schemaVersion") != 1:
            return False, "UnsupportedSchemaVersion", None
        if payload.get("productId") != self._expected_product_id:
            return False, "ProductMismatch", None
        lic_id = payload.get("licenseId")
        if not isinstance(lic_id, str) or len(lic_id) < 8:
            return False, "MalformedPayload", None
        if lic_id in self._revoked_license_ids:
            return False, "LicenseRevoked", None
        if payload.get("hwidVersion") != "v1":
            return False, "UnsupportedHwidVersion", None

        ok_hw, hw_st = match_hwid(payload.get("hwidComponents"), current_hwid, payload.get("hwidMatchPolicy", ""))
        if not ok_hw:
            return False, hw_st, None

        try:
            issued = _parse_utc(payload["issuedAtUtc"])
            not_before = _parse_utc(payload["notBeforeUtc"])
        except Exception:
            return False, "MalformedTimestamp", None

        lic_type = payload.get("licenseType")
        expires_at: dt.datetime | None = None
        if lic_type == "Perpetual":
            if payload.get("expiresAtUtc") is not None:
                return False, "MalformedPayload", None
        elif lic_type in ("TimeLimited", "Trial"):
            try:
                expires_at = _parse_utc(payload["expiresAtUtc"])
            except Exception:
                return False, "MalformedTimestamp", None
        else:
            return False, "UnsupportedLicenseType", None

        min_ver = payload.get("minAppVersion")
        if isinstance(min_ver, str):
            def _sv(v: str) -> tuple[int, int, int]:
                parts = [int(x) for x in v.split(".") if x.isdigit()]
                while len(parts) < 3:
                    parts.append(0)
                return (parts[0], parts[1], parts[2])
            if _sv(self._app_version) < _sv(min_ver):
                return False, "AppVersionTooOld", None

        max_major = payload.get("maxAppMajorVersion")
        if isinstance(max_major, int):
            try:
                cur_major = int(self._app_version.split(".")[0])
            except ValueError:
                return False, "MalformedPayload", None
            if cur_major > max_major:
                return False, "AppMajorVersionExceeded", None

        features = payload.get("features")
        if not isinstance(features, list) or len(features) == 0:
            return False, "MalformedPayload", None

        verified = VerifiedLicense(env["kid"], payload, issued, not_before, expires_at, lic_type == "Perpetual")
        return self.validate_now(verified, now_utc, clock_guard=clock_guard)

    def verify_and_apply_unlock(
        self,
        compact_unlock_code: str,
        expected_license_id: str,
        current_hwid: dict[str, str | None],
        expected_nonce: str,
        clock_guard: DualStoreClockGuard,
        now_utc: dt.datetime,
        hwid_policy: str = "anchored_v1",
    ) -> bool:
        if self._pub_key is None or not self._expected_kid or not isinstance(compact_unlock_code, str):
            return False
        parts = re.sub(r"\s+", "", compact_unlock_code.strip()).split(".")
        if len(parts) != 5 or parts[0] != "HISNU1" or parts[1] != COMPACT_ALG_CODE:
            return False
        if parts[2] in self._revoked_kids:
            return False
        if not hmac.compare_digest(parts[2].encode("ascii"), self._expected_kid.encode("ascii")):
            return False
        try:
            payload_bytes = b64url_decode(parts[3])
            sig_bytes = b64url_decode(parts[4])
        except Exception:
            return False
        msg = f"{UNLOCK_FORMAT}|{ALG_RSAPSS_SHA256}|{parts[2]}|{parts[3]}".encode("utf-8")
        try:
            self._pub_key.verify(sig_bytes, msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_LENGTH), hashes.SHA256())
        except InvalidSignature:
            return False
        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            return False
        if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
            return False
        if payload.get("licenseId") != expected_license_id:
            return False
        nonce = str(payload.get("nonce", ""))
        if not hmac.compare_digest(nonce.encode("utf-8"), expected_nonce.encode("utf-8")):
            return False
        if clock_guard.is_nonce_consumed(nonce):
            return False
        ok_hw, _ = match_hwid(payload.get("hwidComponents"), current_hwid, hwid_policy)
        if not ok_hw:
            return False
        clock_guard.reset_after_unlock(expected_license_id, nonce, now_utc)
        return True

    @staticmethod
    def validate_now(
        lic: VerifiedLicense | None,
        now_utc: dt.datetime,
        required_feature: str | None = None,
        clock_guard: DualStoreClockGuard | None = None,
    ) -> tuple[bool, str, VerifiedLicense | None]:
        if lic is None:
            return False, "NotActivated", None
        now_norm = now_utc.astimezone(dt.timezone.utc)
        if now_norm < lic.not_before_utc:
            return False, "NotYetValid", None
        if lic.expires_at_utc is not None and now_norm > lic.expires_at_utc:
            return False, "Expired", None
        if clock_guard is not None and not clock_guard.check_and_advance(lic, now_norm):
            return False, "ClockTampered", None
        if required_feature and not lic.has_feature(required_feature):
            return False, "NotActivated", None
        return True, "Activated", lic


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
        "createdAtUtc": (created_at_utc or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    check = hashlib.sha256(payload_b64.encode("ascii")).hexdigest()[:8]
    return f"HISNREQ1.{payload_b64}.{check}"


def parse_activation_request(code: str) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(code, str) or not code.strip():
        return False, "MalformedRequest", None
    parts = re.sub(r"\s+", "", code.strip()).split(".")
    if len(parts) != 3 or parts[0] != "HISNREQ1":
        return False, "MalformedRequest", None
    expected_check = hashlib.sha256(parts[1].encode("ascii")).hexdigest()[:8]
    if not hmac.compare_digest(parts[2].lower().encode("ascii"), expected_check.encode("ascii")):
        return False, "RequestChecksumMismatch", None
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return False, "MalformedRequestPayload", None
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        return False, "UnsupportedSchemaVersion", None
    return True, "ValidRequest", payload


class HisnFeatureGuard:
    """Service-layer guard for Python applications (default ClientProtected)."""

    def __init__(
        self,
        verifier: HisnVerifier,
        license_path: pathlib.Path,
        hwid_provider: Callable[[], dict[str, str | None]],
        clock_guard: DualStoreClockGuard | None = None,
        clock_provider: Callable[[], dt.datetime] | None = None,
    ) -> None:
        self._verifier = verifier
        self._license_path = license_path
        self._hwid_provider = hwid_provider
        self._clock_guard = clock_guard
        self._clock_provider = clock_provider or (lambda: dt.datetime.now(dt.timezone.utc))
        self._cached: VerifiedLicense | None = None
        self._cached_mtime: float = -1.0

    def ensure_allowed(self, required_feature: str | None = None) -> tuple[bool, str]:
        if not self._license_path.is_file():
            return False, "LicenseFileMissing"
        mtime = self._license_path.stat().st_mtime
        now = self._clock_provider()
        if self._cached is None or mtime != self._cached_mtime:
            ok, st, lic = self._verifier.verify_license(
                self._license_path.read_text(encoding="utf-8"),
                self._hwid_provider(),
                now,
                self._clock_guard,
            )
            if not ok:
                self._cached = None
                return False, st
            self._cached = lic
            self._cached_mtime = mtime
        ok, st, _ = HisnVerifier.validate_now(self._cached, now, required_feature, self._clock_guard)
        return ok, st
