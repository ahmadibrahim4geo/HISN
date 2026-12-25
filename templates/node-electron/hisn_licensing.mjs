/**
 * HISN v1 Production Licensing Module for Node.js & Electron (Zero External Dependencies).
 *
 * Uses built-in node:crypto with RSA-PSS-SHA256 (MGF1-SHA256, mandatory saltLength = 32),
 * unpadded Base64Url, SPKI DER kid, 4-signal OEM-filtered HISN-HWID-V1 (anchored_v1 / strict),
 * Dual-Store Monotonic Clock Guard, and Fail-Closed verification.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const LICENSE_FORMAT = 'HISN-LIC-V1';
export const UNLOCK_FORMAT = 'HISN-UNLOCK-V1';
export const ALG_RSAPSS_SHA256 = 'RSAPSS-SHA256';
export const COMPACT_ALG_CODE = 'RP256';
export const PSS_SALT_LENGTH = 32;

const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const KID_RE = /^[0-9a-f]{16}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const OEM_PLACEHOLDERS = new Set([
  '',
  'default string',
  'to be filled by o.e.m.',
  'to be filled by oem',
  'none',
  'n/a',
  'na',
  'not applicable',
  'not specified',
  'unknown',
  'system serial number',
  'base board serial number',
  'baseboard serial number',
  'chassis serial number',
  'system product name',
  '0',
  '00000000',
  '00000000-0000-0000-0000-000000000000',
  'ffffffff-ffff-ffff-ffff-ffffffffffff',
  '11111111-1111-1111-1111-111111111111',
  '03000200-0400-0500-0006-000700080009',
  '123456789',
  '0123456789',
]);

export function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

export function b64urlDecode(token) {
  if (typeof token !== 'string' || !token || token.includes('=') || !B64URL_RE.test(token)) {
    throw new Error('Invalid unpadded Base64Url token');
  }
  return Buffer.from(token, 'base64url');
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function computeKidFromPublicPem(publicKeyPem) {
  if (!publicKeyPem || typeof publicKeyPem !== 'string') {
    throw new Error('Missing public key PEM');
  }
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const spkiDer = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(spkiDer).slice(0, 16);
}

export function licenseSigningInput(alg, kid, payloadB64) {
  return Buffer.from(`${LICENSE_FORMAT}|${alg}|${kid}|${payloadB64}`, 'utf8');
}

export function unlockSigningInput(alg, kid, payloadB64) {
  return Buffer.from(`${UNLOCK_FORMAT}|${alg}|${kid}|${payloadB64}`, 'utf8');
}

export function signRsaPssSha256(privateKeyPem, messageBuf, saltLength = PSS_SALT_LENGTH) {
  return crypto.sign('sha256', messageBuf, {
    key: privateKeyPem,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength,
  });
}

export function verifyRsaPssSha256(publicKeyPem, messageBuf, signatureBuf) {
  try {
    return crypto.verify(
      'sha256',
      messageBuf,
      {
        key: publicKeyPem,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: PSS_SALT_LENGTH,
      },
      signatureBuf
    );
  } catch {
    return false;
  }
}

function fixedTimeEqualsAscii(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'ascii'), Buffer.from(b, 'ascii'));
}

// --- HWID v1 ---

export function normalizeHwidSignal(raw) {
  if (typeof raw !== 'string') return null;
  const collapsed = raw.trim().split(/\s+/).filter(Boolean).join(' ');
  if (!collapsed) return null;
  const low = collapsed.toLowerCase();
  if (OEM_PLACEHOLDERS.has(low)) return null;
  const alnum = low.replace(/[^a-z0-9]/g, '');
  if (alnum.length < 4) return null;
  if (new Set(alnum).size === 1) return null;
  return collapsed.toUpperCase();
}

export function hashHwidComponent(productId, slot, rawValue) {
  if (!['a', 'b', 'c', 'd'].includes(slot)) throw new Error(`Invalid slot: ${slot}`);
  const norm = normalizeHwidSignal(rawValue);
  if (norm === null) return null;
  return sha256Hex(Buffer.from(`HISN-HWID-V1|${productId}|${slot}|${norm}`, 'utf8'));
}

export function buildHwidProfile(productId, rawSignals) {
  const components = {
    a: hashHwidComponent(productId, 'a', rawSignals?.a ?? null),
    b: hashHwidComponent(productId, 'b', rawSignals?.b ?? null),
    c: hashHwidComponent(productId, 'c', rawSignals?.c ?? null),
    d: hashHwidComponent(productId, 'd', rawSignals?.d ?? null),
  };
  const availableCount = Object.values(components).filter(Boolean).length;
  const compositeInput = `HISN-HWID-V1|${productId}|composite|${components.a || ''}|${components.b || ''}|${components.c || ''}|${components.d || ''}`;
  const hwidHash = sha256Hex(Buffer.from(compositeInput, 'utf8'));
  const displayCode = `HISN-V1-${hwidHash.slice(0, 4).toUpperCase()}-${hwidHash.slice(4, 8).toUpperCase()}-${hwidHash.slice(8, 12).toUpperCase()}-${hwidHash.slice(12, 16).toUpperCase()}`;
  return { hwidVersion: 'v1', components, availableCount, hwidHash, displayCode };
}

function isValidHash(v) {
  return typeof v === 'string' && SHA256_HEX_RE.test(v);
}

export function matchHwid(issued, current, policy = 'anchored_v1') {
  if (!issued || typeof issued !== 'object' || !current || typeof current !== 'object') {
    return { matched: false, status: 'MalformedHwid' };
  }
  const extraKeys = Object.keys(issued).filter((k) => !['a', 'b', 'c', 'd'].includes(k));
  if (extraKeys.length > 0) return { matched: false, status: 'MalformedHwid' };

  const hasA = isValidHash(issued.a);
  const hasB = isValidHash(issued.b);
  const hasC = isValidHash(issued.c);
  const hasD = isValidHash(issued.d);
  const issuedCount = Number(hasA) + Number(hasB) + Number(hasC) + Number(hasD);
  if (issuedCount < 3) return { matched: false, status: 'InsufficientHwidSignals' };

  const mA = hasA && isValidHash(current.a) && fixedTimeEqualsAscii(issued.a, current.a);
  const mB = hasB && isValidHash(current.b) && fixedTimeEqualsAscii(issued.b, current.b);
  const mC = hasC && isValidHash(current.c) && fixedTimeEqualsAscii(issued.c, current.c);
  const mD = hasD && isValidHash(current.d) && fixedTimeEqualsAscii(issued.d, current.d);

  if (policy === 'strict') {
    if (issuedCount !== 4) return { matched: false, status: 'InsufficientHwidSignals' };
    return mA && mB && mC && mD
      ? { matched: true, status: 'MatchedStrict' }
      : { matched: false, status: 'MachineMismatch' };
  }

  if (policy === 'anchored_v1') {
    if (!hasA) {
      return mB && mC && mD
        ? { matched: true, status: 'MatchedNoAnchorBCD' }
        : { matched: false, status: 'MachineMismatch' };
    }
    if (mA && Number(mB) + Number(mC) + Number(mD) >= 1) {
      return { matched: true, status: 'MatchedAnchored' };
    }
    if (mB && mC && mD) {
      return { matched: true, status: 'MatchedBoardSwapBCD' };
    }
    return { matched: false, status: 'MachineMismatch' };
  }

  return { matched: false, status: 'UnsupportedHwidPolicy' };
}

// --- Dual-Store Clock Guard (atomic file + shadow file with HMAC integrity) ---

export class DualStoreClockGuard {
  constructor(productId, primaryPath, shadowPath, hmacSecretBytes, driftToleranceSeconds = 2700, minPersistIntervalSeconds = 60) {
    this.productId = productId;
    this.primaryPath = primaryPath;
    this.shadowPath = shadowPath;
    this.hmacKey = crypto.createHash('sha256').update(Buffer.concat([Buffer.from(`HISN-CLOCK-V1|${productId}|`), Buffer.from(hmacSecretBytes)])).digest();
    this.driftToleranceSeconds = driftToleranceSeconds;
    this.minPersistIntervalSeconds = minPersistIntervalSeconds;
  }

  _seal(obj) {
    const payloadB64 = b64urlEncode(Buffer.from(JSON.stringify(obj), 'utf8'));
    const mac = crypto.createHmac('sha256', this.hmacKey).update(payloadB64).digest('hex');
    return `${payloadB64}.${mac}`;
  }

  _unseal(raw) {
    const parts = raw.trim().split('.');
    if (parts.length !== 2) return null;
    const expected = crypto.createHmac('sha256', this.hmacKey).update(parts[0]).digest('hex');
    if (!fixedTimeEqualsAscii(parts[1], expected)) return null;
    try {
      const obj = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
      return obj && typeof obj.lastSeenUnix === 'number' ? obj : null;
    } catch {
      return null;
    }
  }

  _writeAtomic(targetPath, text) {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    const tmp = `${targetPath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, text, 'utf8');
    fs.renameSync(tmp, targetPath);
  }

  _persistBoth(state) {
    const sealed = this._seal(state);
    this._writeAtomic(this.primaryPath, sealed);
    this._writeAtomic(this.shadowPath, sealed);
  }

  checkAndAdvance(verifiedLicense, nowMs) {
    if (verifiedLicense.isPerpetual && verifiedLicense.expiresAtMs === null) return true;
    const pExists = fs.existsSync(this.primaryPath);
    const sExists = fs.existsSync(this.shadowPath);
    const nowUnix = Math.floor(nowMs / 1000);

    if (!pExists && !sExists) {
      this._persistBoth({ licenseId: verifiedLicense.payload.licenseId, lastSeenUnix: nowUnix, consumedUnlockNonces: [] });
      return true;
    }
    if (pExists !== sExists) return false;

    const pState = this._unseal(fs.readFileSync(this.primaryPath, 'utf8'));
    const sState = this._unseal(fs.readFileSync(this.shadowPath, 'utf8'));
    if (!pState || !sState) return false;

    const maxSeen = Math.max(pState.lastSeenUnix, sState.lastSeenUnix);
    if (nowUnix + this.driftToleranceSeconds < maxSeen) return false;

    const merged = Array.from(new Set([...(pState.consumedUnlockNonces || []), ...(sState.consumedUnlockNonces || [])]));
    const outOfSync =
      pState.lastSeenUnix !== sState.lastSeenUnix ||
      pState.licenseId !== verifiedLicense.payload.licenseId ||
      sState.licenseId !== verifiedLicense.payload.licenseId ||
      merged.length !== (pState.consumedUnlockNonces || []).length ||
      merged.length !== (sState.consumedUnlockNonces || []).length;
    if (outOfSync || nowUnix >= maxSeen + this.minPersistIntervalSeconds) {
      this._persistBoth({
        licenseId: verifiedLicense.payload.licenseId,
        lastSeenUnix: Math.max(maxSeen, nowUnix),
        consumedUnlockNonces: merged,
      });
    }
    return true;
  }

  isNonceConsumed(nonce) {
    for (const p of [this.primaryPath, this.shadowPath]) {
      if (fs.existsSync(p)) {
        const st = this._unseal(fs.readFileSync(p, 'utf8'));
        if (st && Array.isArray(st.consumedUnlockNonces) && st.consumedUnlockNonces.includes(nonce)) {
          return true;
        }
      }
    }
    return false;
  }

  resetAfterUnlock(licenseId, consumedNonce, nowMs) {
    const existing = new Set([consumedNonce]);
    for (const p of [this.primaryPath, this.shadowPath]) {
      if (fs.existsSync(p)) {
        const st = this._unseal(fs.readFileSync(p, 'utf8'));
        if (st && Array.isArray(st.consumedUnlockNonces)) {
          for (const n of st.consumedUnlockNonces) existing.add(n);
        }
      }
    }
    this._persistBoth({
      licenseId,
      lastSeenUnix: Math.floor(nowMs / 1000),
      consumedUnlockNonces: Array.from(existing),
    });
  }
}

// --- Parsing, Issuance, Verification ---

export function parseLicenseInput(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) throw new Error('Empty license input');
  const trimmed = rawText.replace(/^\uFEFF/, '').trim();
  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed);
    const keys = Object.keys(obj).sort().join(',');
    if (keys !== 'alg,format,kid,payloadB64,signature') throw new Error('Envelope keys mismatch');
    return obj;
  }
  const cleaned = trimmed.replace(/\s+/g, '');
  const parts = cleaned.split('.');
  if (parts.length !== 5 || parts[0] !== 'HISN1') throw new Error('Invalid compact HISN1');
  return {
    format: LICENSE_FORMAT,
    alg: parts[1] === COMPACT_ALG_CODE ? ALG_RSAPSS_SHA256 : parts[1],
    kid: parts[2],
    payloadB64: parts[3],
    signature: parts[4],
  };
}

export function issueLicense(privateKeyPem, payload, saltLength = PSS_SALT_LENGTH) {
  const pubPem = crypto.createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
  const kid = computeKidFromPublicPem(pubPem);
  const payloadB64 = b64urlEncode(Buffer.from(JSON.stringify(payload), 'utf8'));
  const msg = licenseSigningInput(ALG_RSAPSS_SHA256, kid, payloadB64);
  const sigB64 = b64urlEncode(signRsaPssSha256(privateKeyPem, msg, saltLength));
  const envelope = { format: LICENSE_FORMAT, alg: ALG_RSAPSS_SHA256, kid, payloadB64, signature: sigB64 };
  const compact = `HISN1.${COMPACT_ALG_CODE}.${kid}.${payloadB64}.${sigB64}`;
  return { envelope, compact };
}

function compareSemver(current, minimum) {
  const parse = (s) => s.split('.').map((x) => parseInt(x, 10) || 0).concat([0, 0, 0]).slice(0, 3);
  const a = parse(current);
  const b = parse(minimum);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return 0;
}

export class HisnVerifier {
  constructor({ publicKeyPem, expectedProductId, appVersion = '1.0.0', revokedKids = [], revokedLicenseIds = [] }) {
    this._publicKeyPem = publicKeyPem || '';
    this._expectedProductId = expectedProductId || '';
    this._appVersion = appVersion;
    this._revokedKids = new Set(revokedKids);
    this._revokedLicenseIds = new Set(revokedLicenseIds);
    try {
      this._expectedKid = this._publicKeyPem ? computeKidFromPublicPem(this._publicKeyPem) : '';
    } catch {
      this._expectedKid = '';
    }
    Object.freeze(this);
  }

  verifyLicense(rawInput, currentHwid, nowDate, clockGuard = null) {
    if (!this._publicKeyPem || !this._expectedKid) {
      return { isValid: false, status: 'MissingPublicKey', license: null };
    }

    let env;
    try {
      env = typeof rawInput === 'string' ? parseLicenseInput(rawInput) : rawInput;
    } catch {
      return { isValid: false, status: 'MalformedEnvelope', license: null };
    }

    if (env.format !== LICENSE_FORMAT) return { isValid: false, status: 'UnsupportedFormat', license: null };
    if (env.alg !== ALG_RSAPSS_SHA256) return { isValid: false, status: 'AlgorithmMismatch', license: null };
    if (typeof env.kid !== 'string' || !KID_RE.test(env.kid)) return { isValid: false, status: 'InvalidKid', license: null };
    if (this._revokedKids.has(env.kid)) return { isValid: false, status: 'KeyRevoked', license: null };
    if (!fixedTimeEqualsAscii(env.kid, this._expectedKid)) return { isValid: false, status: 'KeyMismatch', license: null };

    let payloadBytes;
    let sigBytes;
    try {
      payloadBytes = b64urlDecode(env.payloadB64);
      sigBytes = b64urlDecode(env.signature);
    } catch {
      return { isValid: false, status: 'MalformedEncoding', license: null };
    }

    const msg = licenseSigningInput(env.alg, env.kid, env.payloadB64);
    if (!verifyRsaPssSha256(this._publicKeyPem, msg, sigBytes)) {
      return { isValid: false, status: 'InvalidSignature', license: null };
    }

    let payload;
    try {
      payload = JSON.parse(payloadBytes.toString('utf8'));
    } catch {
      return { isValid: false, status: 'MalformedPayload', license: null };
    }

    if (!payload || typeof payload !== 'object') return { isValid: false, status: 'MalformedPayload', license: null };
    if (payload.schemaVersion !== 1) return { isValid: false, status: 'UnsupportedSchemaVersion', license: null };
    if (payload.productId !== this._expectedProductId) return { isValid: false, status: 'ProductMismatch', license: null };
    if (typeof payload.licenseId !== 'string' || payload.licenseId.length < 8) return { isValid: false, status: 'MalformedPayload', license: null };
    if (this._revokedLicenseIds.has(payload.licenseId)) return { isValid: false, status: 'LicenseRevoked', license: null };
    if (payload.hwidVersion !== 'v1') return { isValid: false, status: 'UnsupportedHwidVersion', license: null };

    const hw = matchHwid(payload.hwidComponents, currentHwid, payload.hwidMatchPolicy);
    if (!hw.matched) return { isValid: false, status: hw.status, license: null };

    const issuedAtMs = Date.parse(payload.issuedAtUtc);
    const notBeforeMs = Date.parse(payload.notBeforeUtc);
    if (Number.isNaN(issuedAtMs) || Number.isNaN(notBeforeMs)) {
      return { isValid: false, status: 'MalformedTimestamp', license: null };
    }

    let expiresAtMs = null;
    if (payload.licenseType === 'Perpetual') {
      if (payload.expiresAtUtc !== null && payload.expiresAtUtc !== undefined) {
        return { isValid: false, status: 'MalformedPayload', license: null };
      }
    } else if (payload.licenseType === 'TimeLimited' || payload.licenseType === 'Trial') {
      expiresAtMs = Date.parse(payload.expiresAtUtc);
      if (Number.isNaN(expiresAtMs)) return { isValid: false, status: 'MalformedTimestamp', license: null };
    } else {
      return { isValid: false, status: 'UnsupportedLicenseType', license: null };
    }

    if (typeof payload.minAppVersion === 'string' && compareSemver(this._appVersion, payload.minAppVersion) < 0) {
      return { isValid: false, status: 'AppVersionTooOld', license: null };
    }
    if (typeof payload.maxAppMajorVersion === 'number') {
      const major = parseInt(this._appVersion.split('.')[0], 10);
      if (major > payload.maxAppMajorVersion) return { isValid: false, status: 'AppMajorVersionExceeded', license: null };
    }
    if (!Array.isArray(payload.features) || payload.features.length === 0) {
      return { isValid: false, status: 'MalformedPayload', license: null };
    }

    const verified = Object.freeze({
      kid: env.kid,
      payload: Object.freeze({ ...payload }),
      issuedAtMs,
      notBeforeMs,
      expiresAtMs,
      isPerpetual: payload.licenseType === 'Perpetual',
    });

    return HisnVerifier.validateNow(verified, nowDate.getTime(), null, clockGuard);
  }

  static validateNow(verifiedLicense, nowMs, requiredFeature = null, clockGuard = null) {
    if (!verifiedLicense) return { isValid: false, status: 'NotActivated', license: null };
    if (nowMs < verifiedLicense.notBeforeMs) return { isValid: false, status: 'NotYetValid', license: null };
    if (verifiedLicense.expiresAtMs !== null && nowMs > verifiedLicense.expiresAtMs) {
      return { isValid: false, status: 'Expired', license: null };
    }
    if (clockGuard && !clockGuard.checkAndAdvance(verifiedLicense, nowMs)) {
      return { isValid: false, status: 'ClockTampered', license: null };
    }
    if (requiredFeature) {
      const has = verifiedLicense.payload.features.some(
        (f) => f.toLowerCase() === 'full' || f.toLowerCase() === requiredFeature.toLowerCase()
      );
      if (!has) return { isValid: false, status: 'NotActivated', license: null };
    }
    return { isValid: true, status: 'Activated', license: verifiedLicense };
  }

  verifyAndApplyUnlock(compactUnlockCode, expectedLicenseId, currentHwid, expectedNonce, clockGuard, nowMs, hwidPolicy = 'anchored_v1') {
    if (!this._publicKeyPem || !this._expectedKid || typeof compactUnlockCode !== 'string') return false;
    const cleaned = compactUnlockCode.trim().replace(/\s+/g, '');
    const parts = cleaned.split('.');
    if (parts.length !== 5 || parts[0] !== 'HISNU1' || parts[1] !== COMPACT_ALG_CODE) return false;
    if (this._revokedKids.has(parts[2])) return false;
    if (!fixedTimeEqualsAscii(parts[2], this._expectedKid)) return false;

    let payloadBytes;
    let sigBytes;
    try {
      payloadBytes = b64urlDecode(parts[3]);
      sigBytes = b64urlDecode(parts[4]);
    } catch {
      return false;
    }

    const msg = unlockSigningInput(ALG_RSAPSS_SHA256, parts[2], parts[3]);
    if (!verifyRsaPssSha256(this._publicKeyPem, msg, sigBytes)) return false;

    let payload;
    try {
      payload = JSON.parse(payloadBytes.toString('utf8'));
    } catch {
      return false;
    }
    if (!payload || payload.schemaVersion !== 1 || payload.licenseId !== expectedLicenseId) return false;
    if (!fixedTimeEqualsAscii(payload.nonce, expectedNonce)) return false;
    if (clockGuard.isNonceConsumed(payload.nonce)) return false;
    if (!matchHwid(payload.hwidComponents, currentHwid, hwidPolicy).matched) return false;

    clockGuard.resetAfterUnlock(expectedLicenseId, payload.nonce, nowMs);
    return true;
  }
}

export class HisnFeatureGuard {
  constructor({ verifier, licenseFilePath, hwidProvider, clockGuard = null, clockProvider = () => new Date() }) {
    this._verifier = verifier;
    this._licenseFilePath = licenseFilePath;
    this._hwidProvider = hwidProvider;
    this._clockGuard = clockGuard;
    this._clockProvider = clockProvider;
    this._cached = null;
    this._cachedMtimeMs = -1;
  }

  ensureAllowed(requiredFeature = null) {
    if (!fs.existsSync(this._licenseFilePath)) {
      return { isValid: false, status: 'LicenseFileMissing', license: null };
    }
    const mtimeMs = fs.statSync(this._licenseFilePath).mtimeMs;
    const nowDate = this._clockProvider();
    if (!this._cached || mtimeMs !== this._cachedMtimeMs) {
      const raw = fs.readFileSync(this._licenseFilePath, 'utf8');
      const fresh = this._verifier.verifyLicense(raw, this._hwidProvider(), nowDate, this._clockGuard);
      if (!fresh.isValid) {
        this._cached = null;
        return fresh;
      }
      this._cached = fresh.license;
      this._cachedMtimeMs = mtimeMs;
    }
    return HisnVerifier.validateNow(this._cached, nowDate.getTime(), requiredFeature, this._clockGuard);
  }
}

export function createActivationRequest(productId, appVersion, hwidComponents, nonce = null, createdAtDate = new Date()) {
  const payload = {
    schemaVersion: 1,
    productId,
    appVersion,
    hwidVersion: 'v1',
    hwidComponents,
    nonce: nonce || b64urlEncode(crypto.randomBytes(18)),
    createdAtUtc: createdAtDate.toISOString().replace(/\.\d{3}Z$/, 'Z'),
  };
  const payloadB64 = b64urlEncode(Buffer.from(JSON.stringify(payload), 'utf8'));
  const check = sha256Hex(Buffer.from(payloadB64, 'ascii')).slice(0, 8);
  return `HISNREQ1.${payloadB64}.${check}`;
}

export function parseActivationRequest(code) {
  const cleaned = code.trim().replace(/\s+/g, '');
  const parts = cleaned.split('.');
  if (parts.length !== 3 || parts[0] !== 'HISNREQ1') return { isValid: false, status: 'MalformedRequest', payload: null };
  const expected = sha256Hex(Buffer.from(parts[1], 'ascii')).slice(0, 8);
  if (!fixedTimeEqualsAscii(parts[2].toLowerCase(), expected)) return { isValid: false, status: 'RequestChecksumMismatch', payload: null };
  try {
    const payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
    if (payload.schemaVersion !== 1) return { isValid: false, status: 'UnsupportedSchemaVersion', payload: null };
    return { isValid: true, status: 'ValidRequest', payload };
  } catch {
    return { isValid: false, status: 'MalformedRequestPayload', payload: null };
  }
}
