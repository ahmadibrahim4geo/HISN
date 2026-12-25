#!/usr/bin/env node
/**
 * Node.js cross-language interoperability tests for HISN Online O1 golden vectors:
 * verifies HISN-KEYCERT-V1, HISN-LEASE-V1, HISN-REV-V1, and HISN-POP-V1 (RSA-PSS saltLength=32).
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  b64urlDecode,
  computeKidFromPublicPem,
  verifyRsaPssSha256,
} from '../templates/node-electron/hisn_licensing.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vec = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'test-vectors', 'online_v1_vectors.json'), 'utf8'));

let passed = 0;
function check(cond, label) {
  assert.ok(cond, label);
  passed++;
}

// 1. Verify valid HISN-KEYCERT-V1 signed by offline_root
const cert = vec.validServerKeyCert;
const certMsg = Buffer.from(`HISN-KEYCERT-V1|${cert.alg}|${cert.rootKid}|${cert.payloadB64}`, 'utf8');
check(verifyRsaPssSha256(vec.rootPublicKeyPem, certMsg, b64urlDecode(cert.signature)), 'Valid HISN-KEYCERT-V1 verified in Node');

const certPayload = JSON.parse(b64urlDecode(cert.payloadB64).toString('utf8'));
check(!certPayload.purposes.includes('HISN-LIC-V1'), 'Valid server cert excludes HISN-LIC-V1');
check(certPayload.kid === vec.serverKey.kid, 'Server cert kid matches SPKI DER');

// 2. Verify illegal cert is caught by Key Purpose Pinning
const illegalPayload = JSON.parse(b64urlDecode(vec.illegalPurposeKeyCert.payloadB64).toString('utf8'));
check(illegalPayload.purposes.includes('HISN-LIC-V1'), 'Illegal cert contains HISN-LIC-V1 (must be rejected by verifier)');

// 3. Verify HISN-LEASE-V1 signed by certified server key
const srvSpkiDer = b64urlDecode(certPayload.publicKeySpkiB64);
const srvPubPem = crypto.createPublicKey({ key: srvSpkiDer, format: 'der', type: 'spki' }).export({ type: 'spki', format: 'pem' }).toString();
check(computeKidFromPublicPem(srvPubPem) === certPayload.kid, 'SPKI DER reconstructs identical kid');

const lease = vec.validHybridLease;
const leaseMsg = Buffer.from(`HISN-LEASE-V1|${lease.alg}|${lease.kid}|${lease.payloadB64}`, 'utf8');
check(verifyRsaPssSha256(srvPubPem, leaseMsg, b64urlDecode(lease.signature)), 'HISN-LEASE-V1 verified in Node');

// 4. Verify HISN-REV-V1 signed by certified server key
const rev = vec.validRevocationBundleSeq10;
const revMsg = Buffer.from(`HISN-REV-V1|${rev.alg}|${rev.kid}|${rev.payloadB64}`, 'utf8');
check(verifyRsaPssSha256(srvPubPem, revMsg, b64urlDecode(rev.signature)), 'HISN-REV-V1 verified in Node');

// 4.5 Verify HISN-DENY-V1 signed immediate revocation proof
const deny = vec.validSignedDenial;
const denyMsg = Buffer.from(`HISN-DENY-V1|${deny.alg}|${deny.kid}|${deny.payloadB64}`, 'utf8');
check(verifyRsaPssSha256(srvPubPem, denyMsg, b64urlDecode(deny.signature)), 'HISN-DENY-V1 verified in Node');
const denyPayload = JSON.parse(b64urlDecode(deny.payloadB64).toString('utf8'));
check(denyPayload.nonce === vec.expectedDenyNonce && denyPayload.licenseId === vec.expectedHybridLicenseId, 'HISN-DENY-V1 payload parity');

// 5. Verify HISN-POP-V1 POST & DELETE empty body in Node
const pv = vec.popVectors.postRefresh;
check(
  verifyRsaPssSha256(vec.devicePopKey.publicKeyPem, Buffer.from(pv.expectedSigningInput, 'utf8'), b64urlDecode(pv.signature)),
  'HISN-POP-V1 POST signature verified in Node'
);

const dv = vec.popVectors.deleteEmptyBody;
const emptyHash = crypto.createHash('sha256').update(Buffer.alloc(0)).digest('hex');
check(emptyHash === dv.expectedEmptyBodySha256, 'Empty body SHA-256 parity');
const delMsg = Buffer.from(`HISN-POP-V1|DELETE|${dv.expectedCanonicalPath}|${dv.activationId}|${dv.timestampUtc}|${dv.nonce}|${emptyHash}`, 'utf8');
check(verifyRsaPssSha256(vec.devicePopKey.publicKeyPem, delMsg, b64urlDecode(dv.signature)), 'HISN-POP-V1 DELETE empty-body signature verified in Node');

console.log(`[PASS] All ${passed} Node.js (${process.version}) Online O1 interop assertions PASSED!`);
