#!/usr/bin/env node
/**
 * Cross-language Node.js interoperability test runner against HISN v1 golden test-vectors.
 * Verifies Python-generated signatures, HWID hashes, all 15 invalid envelopes (incl. saltLength=64),
 * Dual-Store ClockGuard rollback/deletion/unlock, and Node-to-Node round-trip issuance.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  HisnVerifier,
  HisnFeatureGuard,
  DualStoreClockGuard,
  buildHwidProfile,
  computeKidFromPublicPem,
  createActivationRequest,
  issueLicense,
  matchHwid,
  normalizeHwidSignal,
  parseActivationRequest,
} from '../templates/node-electron/hisn_licensing.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsDir = path.resolve(__dirname, '..', 'test-vectors');

const keys = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'test_keys_DO_NOT_USE_IN_PROD.json'), 'utf8'));
const hwidCases = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'hwid_cases.v1.json'), 'utf8'));
const valid = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'valid_envelopes.v1.json'), 'utf8'));
const invalid = JSON.parse(fs.readFileSync(path.join(vectorsDir, 'invalid_envelopes.v1.json'), 'utf8'));

const pubPem = keys.primary.publicKeyPem;
const privPem = keys.primary.privateKeyPem;
const expectedKid = keys.primary.kid;
const productId = valid.productId;
const appVersion = valid.appVersion;
const nowDate = new Date(valid.evaluationNowUtc);

let passed = 0;
function check(cond, msg) {
  assert.ok(cond, msg);
  passed++;
}

// 1. kid derivation parity
check(computeKidFromPublicPem(pubPem) === expectedKid, 'kid matches SPKI DER');

// 2. HWID normalization & OEM filtering
for (const c of hwidCases.normalizationCases) {
  check(normalizeHwidSignal(c.raw) === c.expectedNormalized, `normalize(${c.raw})`);
}

// 3. Deterministic HWID hashes
const full4 = hwidCases.referenceProfiles.full4;
const computed = buildHwidProfile(productId, full4.raw);
check(computed.hwidHash === full4.hwidHash, 'full4 composite hwidHash parity');
check(computed.displayCode === full4.displayCode, 'full4 displayCode parity');
const baseComp = computed.components;

// 4. All 12 HWID policy cases
for (const mc of hwidCases.matchCases) {
  const res = matchHwid(mc.issued, mc.current, mc.policy);
  check(res.matched === mc.expectedMatch && res.status === mc.expectedStatus, `HWID ${mc.id}`);
}

// 5. All valid licenses (JSON + wrapped compact HISN1)
const verifier = new HisnVerifier({ publicKeyPem: pubPem, expectedProductId: productId, appVersion });
for (const lic of valid.licenses) {
  const r1 = verifier.verifyLicense(JSON.stringify(lic.envelope), baseComp, nowDate);
  check(r1.isValid && r1.status === 'Activated' && r1.license.payload.licenseId === lic.expectedLicenseId, `${lic.id} JSON`);

  const wrapped = `\n  ${lic.compact.slice(0, 30)}\r\n ${lic.compact.slice(30)}  `;
  const r2 = verifier.verifyLicense(wrapped, baseComp, nowDate);
  check(r2.isValid && r2.status === 'Activated' && r2.license.payload.licenseId === lic.expectedLicenseId, `${lic.id} HISN1`);
}

// 6. Missing public key fails closed
const emptyVerifier = new HisnVerifier({ publicKeyPem: '', expectedProductId: productId, appVersion });
const rMissing = emptyVerifier.verifyLicense(valid.licenses[0].compact, baseComp, nowDate);
check(!rMissing.isValid && rMissing.status === 'MissingPublicKey', 'MissingPublicKey fail-closed');

// 7. All 15 invalid envelopes
for (const inv of invalid.cases) {
  const v = new HisnVerifier({
    publicKeyPem: pubPem,
    expectedProductId: productId,
    appVersion,
    revokedKids: inv.revokedKids || [],
    revokedLicenseIds: inv.revokedLicenseIds || [],
  });
  const r = v.verifyLicense(inv.envelope, baseComp, nowDate);
  check(!r.isValid && r.status === inv.expectedStatus, `${inv.id}: expected ${inv.expectedStatus}, got ${r.status}`);
}

// 8. Activation request checksum + create roundtrip
const reqOk = parseActivationRequest(valid.activationRequest.code);
check(reqOk.isValid && reqOk.payload.nonce === valid.activationRequest.expectedNonce, 'Valid HISN-REQ-V1');
const reqBad = parseActivationRequest(invalid.corruptedRequestCode);
check(!reqBad.isValid && reqBad.status === 'RequestChecksumMismatch', 'Corrupted HISN-REQ-V1');
const reqCreated = createActivationRequest(productId, appVersion, baseComp);
const reqRound = parseActivationRequest(reqCreated);
check(reqRound.isValid && reqRound.payload.productId === productId, 'Created HISN-REQ-V1 roundtrip');

// 9. DualStoreClockGuard rollback, single-store deletion, unlock + replay rejection
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hisn-node-clk-'));
try {
  const f1 = path.join(tmpDir, 'primary.clk');
  const f2 = path.join(tmpDir, 'shadow.clk');
  const clk = new DualStoreClockGuard(productId, f1, f2, Buffer.from('node-test-device-secret'), 1800);
  const tPlus5d = new Date(nowDate.getTime() + 5 * 86400_000);
  const tPlus4d = new Date(nowDate.getTime() + 4 * 86400_000);

  const timeRes = verifier.verifyLicense(valid.licenses[1].compact, baseComp, tPlus5d, clk);
  check(timeRes.isValid, 'TimeLimited initial check advances clock');

  const rb = HisnVerifier.validateNow(timeRes.license, tPlus4d.getTime(), null, clk);
  check(!rb.isValid && rb.status === 'ClockTampered', '24h clock rollback rejected');

  fs.unlinkSync(f2);
  const del = HisnVerifier.validateNow(timeRes.license, tPlus5d.getTime() + 300_000, null, clk);
  check(!del.isValid && del.status === 'ClockTampered', 'Single-store deletion rejected');

  const unl = valid.clockUnlock;
  check(verifier.verifyAndApplyUnlock(unl.compact, unl.expectedLicenseId, baseComp, unl.expectedNonce, clk, tPlus5d.getTime() + 600_000), 'Valid HISN-UNLOCK-V1');
  check(!verifier.verifyAndApplyUnlock(unl.compact, unl.expectedLicenseId, baseComp, unl.expectedNonce, clk, tPlus5d.getTime() + 660_000), 'Replayed HISN-UNLOCK-V1 rejected');

  const after = HisnVerifier.validateNow(timeRes.license, tPlus5d.getTime() + 720_000, null, clk);
  check(after.isValid, 'Active after verified unlock');

  // Perpetual exempt + HisnFeatureGuard parity
  const perpRes = verifier.verifyLicense(valid.licenses[0].compact, baseComp, nowDate);
  fs.unlinkSync(f1);
  const perpCheck = HisnVerifier.validateNow(perpRes.license, nowDate.getTime() + 86400_000, null, clk);
  check(perpCheck.isValid, 'Perpetual exempt from ClockGuard');

  const licPath = path.join(tmpDir, 'license.hisnlic');
  const guard = new HisnFeatureGuard({
    verifier,
    licenseFilePath: licPath,
    hwidProvider: () => baseComp,
    clockProvider: () => nowDate,
  });
  check(guard.ensureAllowed('Export').status === 'LicenseFileMissing', 'HisnFeatureGuard missing file');
  fs.writeFileSync(licPath, valid.licenses[0].compact, 'utf8');
  check(guard.ensureAllowed('Export').isValid, 'HisnFeatureGuard activated');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// 10. Node-issued license with saltLength=32 accepted, saltLength=64 rejected
const nodeIssued = issueLicense(privPem, {
  schemaVersion: 1,
  productId,
  productName: 'Node Interop Test',
  publisher: 'Ahmad Ibrahim',
  licenseId: 'NODE-2026-ABCDEF123456',
  licenseType: 'Perpetual',
  hwidVersion: 'v1',
  hwidMatchPolicy: 'anchored_v1',
  hwidHash: full4.hwidHash,
  hwidComponents: baseComp,
  issuedAtUtc: valid.evaluationNowUtc,
  notBeforeUtc: valid.evaluationNowUtc,
  expiresAtUtc: null,
  features: ['Full'],
  customer: { name: 'Node User' },
});
check(verifier.verifyLicense(nodeIssued.compact, baseComp, nowDate).isValid, 'Node-issued saltLength=32 accepted');

const nodeBadSalt = issueLicense(privPem, {
  ...JSON.parse(Buffer.from(nodeIssued.envelope.payloadB64, 'base64url').toString('utf8')),
}, 64);
check(verifier.verifyLicense(nodeBadSalt.compact, baseComp, nowDate).status === 'InvalidSignature', 'Node-issued saltLength=64 rejected');

console.log(`[PASS] All ${passed} Node.js (${process.version}) interop assertions PASSED!`);
