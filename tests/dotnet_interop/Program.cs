using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using Hisn.Licensing;

namespace Hisn.DotNetInterop
{
    internal static class Program
    {
        private static int _passed = 0;

        public static int Main(string[] args)
        {
            string vectorsDir = args.Length > 0
                ? args[0]
                : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "test-vectors"));

            Console.WriteLine($"=== HISN .NET Interop Runner ({System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}) ===");
            Console.WriteLine($"Vectors: {vectorsDir}");

            var keysDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vectorsDir, "test_keys_DO_NOT_USE_IN_PROD.json")));
            var hwidDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vectorsDir, "hwid_cases.v1.json")));
            var validDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vectorsDir, "valid_envelopes.v1.json")));
            var invalidDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vectorsDir, "invalid_envelopes.v1.json")));

            string pubPem = keysDoc.RootElement.GetProperty("primary").GetProperty("publicKeyPem").GetString()!;
            string expectedKid = keysDoc.RootElement.GetProperty("primary").GetProperty("kid").GetString()!;
            string productId = validDoc.RootElement.GetProperty("productId").GetString()!;
            string appVersion = validDoc.RootElement.GetProperty("appVersion").GetString()!;
            DateTimeOffset nowUtc = DateTimeOffset.Parse(validDoc.RootElement.GetProperty("evaluationNowUtc").GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

            // 1. kid parity
            AssertEq(HisnCrypto.ComputeKidFromPublicPem(pubPem), expectedKid, "kid derivation matches SPKI DER");

            // 2. HWID normalization & OEM filtering
            foreach (var c in hwidDoc.RootElement.GetProperty("normalizationCases").EnumerateArray())
            {
                string? raw = c.GetProperty("raw").GetString();
                string? exp = c.GetProperty("expectedNormalized").ValueKind == JsonValueKind.Null ? null : c.GetProperty("expectedNormalized").GetString();
                AssertEq(HisnHwid.NormalizeSignal(raw), exp, $"NormalizeSignal('{raw}')");
            }

            // 3. Deterministic HWID profile hashes
            var full4 = hwidDoc.RootElement.GetProperty("referenceProfiles").GetProperty("full4");
            var full4Raw = full4.GetProperty("raw");
            var computed = HisnHwid.BuildProfile(
                productId,
                full4Raw.GetProperty("a").GetString(),
                full4Raw.GetProperty("b").GetString(),
                full4Raw.GetProperty("c").GetString(),
                full4Raw.GetProperty("d").GetString());
            AssertEq(computed.HwidHash, full4.GetProperty("hwidHash").GetString(), "full4 composite hwidHash parity");
            AssertEq(computed.DisplayCode, full4.GetProperty("displayCode").GetString(), "full4 displayCode parity");
            var baseComp = computed.Components;

            // 4. All 12 HWID policy cases
            foreach (var mc in hwidDoc.RootElement.GetProperty("matchCases").EnumerateArray())
            {
                string id = mc.GetProperty("id").GetString()!;
                string policy = mc.GetProperty("policy").GetString()!;
                bool expMatch = mc.GetProperty("expectedMatch").GetBoolean();
                var issued = JsonSerializer.Deserialize<HisnHwidComponents>(mc.GetProperty("issued").GetRawText())!;
                var current = JsonSerializer.Deserialize<HisnHwidComponents>(mc.GetProperty("current").GetRawText())!;
                var res = HisnHwid.Match(issued, current, policy);
                AssertEq(res.Matched, expMatch, $"HWID match case {id}");
            }

            // 5. Valid licenses (JSON + wrapped compact HISN1)
            var verifier = new HisnVerifier(pubPem, productId, appVersion);
            foreach (var lic in validDoc.RootElement.GetProperty("licenses").EnumerateArray())
            {
                string id = lic.GetProperty("id").GetString()!;
                string expLicId = lic.GetProperty("expectedLicenseId").GetString()!;
                string envJson = lic.GetProperty("envelope").GetRawText();
                string compact = lic.GetProperty("compact").GetString()!;

                var rJson = verifier.VerifyLicense(envJson, baseComp, nowUtc);
                AssertEq(rJson.IsValid, true, $"{id} JSON valid ({rJson.Status})");
                AssertEq(rJson.License!.Payload.LicenseId, expLicId, $"{id} JSON licenseId");

                string wrapped = "\r\n  " + compact.Substring(0, 35) + "\n " + compact.Substring(35) + "  ";
                var rComp = verifier.VerifyLicense(wrapped, baseComp, nowUtc);
                AssertEq(rComp.IsValid, true, $"{id} compact HISN1 valid ({rComp.Status})");
            }

            // 6. Missing public key fails closed
            var emptyVerifier = new HisnVerifier("", productId, appVersion);
            var rMissing = emptyVerifier.VerifyLicense(validDoc.RootElement.GetProperty("licenses")[0].GetProperty("compact").GetString()!, baseComp, nowUtc);
            AssertEq(rMissing.IsValid, false, "Missing public key rejected");
            AssertEq(rMissing.Status, HisnValidationStatus.MissingPublicKey, "Missing public key status");

            // 7. All 15 invalid envelopes rejected with exact status
            foreach (var inv in invalidDoc.RootElement.GetProperty("cases").EnumerateArray())
            {
                string id = inv.GetProperty("id").GetString()!;
                string expStatus = inv.GetProperty("expectedStatus").GetString()!;
                string envJson = inv.GetProperty("envelope").GetRawText();
                var revKids = ReadStringList(inv, "revokedKids");
                var revLics = ReadStringList(inv, "revokedLicenseIds");
                var v = new HisnVerifier(pubPem, productId, appVersion, revKids, revLics);
                var r = v.VerifyLicense(envJson, baseComp, nowUtc);
                AssertEq(r.IsValid, false, $"{id} must be rejected");
                AssertEq(r.Status.ToString(), expStatus, $"{id} exact status");
            }

            // 8. Activation request valid + corrupted checksum
            string reqCode = validDoc.RootElement.GetProperty("activationRequest").GetProperty("code").GetString()!;
            AssertEq(HisnVerifier.TryParseActivationRequestCode(reqCode, out var reqPayload), true, "Valid HISN-REQ-V1");
            AssertEq(reqPayload!.Nonce, validDoc.RootElement.GetProperty("activationRequest").GetProperty("expectedNonce").GetString(), "Request nonce parity");
            AssertEq(HisnVerifier.TryParseActivationRequestCode(invalidDoc.RootElement.GetProperty("corruptedRequestCode").GetString()!, out _), false, "Corrupted HISN-REQ-V1 rejected");

            // 9. Dual-Store Clock Guard: rollback, single-store deletion, perpetual exemption, single-use unlock + replay rejection
            string tmpDir = Path.Combine(Path.GetTempPath(), "hisn_clk_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string f1 = Path.Combine(tmpDir, "primary.clk");
                string f2 = Path.Combine(tmpDir, "shadow.clk");
                var clk = new HisnClockGuard(productId + "_test", new FileClockStore(f1), new FileClockStore(f2), TimeSpan.FromMinutes(30));

                var timeLic = verifier.VerifyLicense(validDoc.RootElement.GetProperty("licenses")[1].GetProperty("compact").GetString()!, baseComp, nowUtc.AddDays(5), clk);
                AssertEq(timeLic.IsValid, true, "TimeLimited initial check advances clock (+5d)");

                // Rollback 1 day (still after notBeforeUtc, but 24h before lastSeenUtc) -> ClockTampered!
                var rolledBack = HisnVerifier.ValidateNow(timeLic.License, nowUtc.AddDays(4), null, clk);
                AssertEq(rolledBack.IsValid, false, "24h clock rollback rejected");
                AssertEq(rolledBack.Status, HisnValidationStatus.ClockTampered, "24h clock rollback status");

                // Single-store deletion -> ClockTampered!
                File.Delete(f2);
                var deletedShadow = HisnVerifier.ValidateNow(timeLic.License, nowUtc.AddDays(5).AddMinutes(5), null, clk);
                AssertEq(deletedShadow.IsValid, false, "Single-store deletion rejected");
                AssertEq(deletedShadow.Status, HisnValidationStatus.ClockTampered, "Single-store deletion status");

                // Apply single-use HISN-UNLOCK-V1 -> unlocks and re-syncs both stores!
                var unlObj = validDoc.RootElement.GetProperty("clockUnlock");
                string unlCode = unlObj.GetProperty("compact").GetString()!;
                string unlLicId = unlObj.GetProperty("expectedLicenseId").GetString()!;
                string unlNonce = unlObj.GetProperty("expectedNonce").GetString()!;
                bool unlocked = verifier.TryVerifyAndApplyUnlock(unlCode, unlLicId, baseComp, unlNonce, clk, nowUtc.AddDays(5).AddMinutes(10));
                AssertEq(unlocked, true, "Valid HISN-UNLOCK-V1 unlocks clock guard");

                // Replaying the same unlock code MUST fail!
                bool replayed = verifier.TryVerifyAndApplyUnlock(unlCode, unlLicId, baseComp, unlNonce, clk, nowUtc.AddDays(5).AddMinutes(11));
                AssertEq(replayed, false, "Replayed HISN-UNLOCK-V1 rejected");

                // Now ValidateNow succeeds again
                var afterUnlock = HisnVerifier.ValidateNow(timeLic.License, nowUtc.AddDays(5).AddMinutes(12), null, clk);
                AssertEq(afterUnlock.IsValid, true, "TimeLimited active after verified unlock");

                // Perpetual license exempt from clock tampering
                var perpLic = verifier.VerifyLicense(validDoc.RootElement.GetProperty("licenses")[0].GetProperty("compact").GetString()!, baseComp, nowUtc);
                File.Delete(f1);
                var perpCheck = HisnVerifier.ValidateNow(perpLic.License, nowUtc.AddDays(1), null, clk);
                AssertEq(perpCheck.IsValid, true, "Perpetual license exempt from ClockGuard");
            }
            finally
            {
                if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
            }

            // 10. HISN v1.2 Content Encryption (AES-256-GCM + AAD file-swap + tamper + 100 unique nonces)
            // Runs native AesGcm on .NET 10 and Windows CNG bcrypt.dll P/Invoke on .NET Framework 4.8!
            byte[] contentKey = new byte[32];
            for (int i = 0; i < 32; i++) contentKey[i] = (byte)(0xA5 ^ i);
            byte[] mapBytes = System.Text.Encoding.UTF8.GetBytes("HISN-EDUCATIONAL-MAP-BINARY-PAYLOAD-2026");

            byte[] encMap = HisnContentCrypto.EncryptAsset(contentKey, mapBytes, productId, "data/maps/egypt_01.jpg");
            byte[] decMap = HisnContentCrypto.DecryptAsset(contentKey, encMap, productId, "DATA\\maps\\EGYPT_01.jpg"); // normalized path parity
            AssertEq(System.Text.Encoding.UTF8.GetString(decMap), System.Text.Encoding.UTF8.GetString(mapBytes), "v1.2 AES-256-GCM decrypt roundtrip");

            // File-swapping attack (wrong logicalPath AAD) MUST fail!
            bool swapFailed = false;
            try { HisnContentCrypto.DecryptAsset(contentKey, encMap, productId, "data/maps/egypt_02.jpg"); }
            catch (System.Security.Cryptography.CryptographicException) { swapFailed = true; }
            AssertEq(swapFailed, true, "v1.2 AAD file-swap rejected");

            // 1-bit ciphertext tamper MUST fail!
            byte[] tampered = (byte[])encMap.Clone();
            tampered[tampered.Length - 1] ^= 0x01;
            bool tamperFailed = false;
            try { HisnContentCrypto.DecryptAsset(contentKey, tampered, productId, "data/maps/egypt_01.jpg"); }
            catch (System.Security.Cryptography.CryptographicException) { tamperFailed = true; }
            AssertEq(tamperFailed, true, "v1.2 1-bit ciphertext tamper rejected");

            // Nonce uniqueness across 100 encryptions
            var nonces = new HashSet<string>();
            for (int i = 0; i < 100; i++)
            {
                byte[] e = HisnContentCrypto.EncryptAsset(contentKey, mapBytes, productId, "data/maps/egypt_01.jpg");
                nonces.Add(HisnCrypto.ToLowerHex(HisnContentCrypto.ExtractNonce(e)));
            }
            AssertEq(nonces.Count, 100, "v1.2 100/100 unique 96-bit GCM nonces");

            // 11. HISN Online O1 golden vectors cross-language verification in .NET
            var o1Doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vectorsDir, "online_v1_vectors.json")));
            var o1Root = o1Doc.RootElement;
            string o1RootPem = o1Root.GetProperty("rootPublicKeyPem").GetString()!;
            string o1SrvPem = o1Root.GetProperty("serverKey").GetProperty("publicKeyPem").GetString()!;
            string o1SrvKid = o1Root.GetProperty("serverKey").GetProperty("kid").GetString()!;
            string o1DevPem = o1Root.GetProperty("devicePopKey").GetProperty("publicKeyPem").GetString()!;

            // v1 verifier MUST reject schemaVersion 2 Hybrid license fail-closed
            var rHybV2 = verifier.VerifyLicense(o1Root.GetProperty("hybridSchemaV2License").GetRawText(), baseComp, nowUtc);
            AssertEq(rHybV2.IsValid, false, "O1 v1 verifier rejects schemaVersion 2");
            AssertEq(rHybV2.Status, HisnValidationStatus.UnsupportedSchemaVersion, "O1 schemaVersion 2 exact status");

            // v1 verifier MUST reject license forged by server key
            var rSrvForged = verifier.VerifyLicense(o1Root.GetProperty("forgedLicenseByServerKey").GetRawText(), baseComp, nowUtc);
            AssertEq(rSrvForged.IsValid, false, "O1 server-forged HISN-LIC-V1 rejected");

            // Verify HISN-KEYCERT-V1
            var certEl = o1Root.GetProperty("validServerKeyCert");
            byte[] certMsg = System.Text.Encoding.UTF8.GetBytes($"HISN-KEYCERT-V1|{certEl.GetProperty("alg").GetString()}|{certEl.GetProperty("rootKid").GetString()}|{certEl.GetProperty("payloadB64").GetString()}");
            AssertEq(HisnCrypto.TryBase64UrlDecode(certEl.GetProperty("signature").GetString(), out byte[] certSig), true, "O1 keycert sig decode");
            AssertEq(HisnCrypto.VerifyRsaPssSha256(o1RootPem, certMsg, certSig), true, "O1 HISN-KEYCERT-V1 verified in .NET");
            AssertEq(HisnCrypto.ComputeKidFromPublicPem(o1SrvPem), o1SrvKid, "O1 server kid parity");

            // Verify HISN-LEASE-V1, HISN-REV-V1, HISN-DENY-V1
            void VerifyO1Env(string propName, string fmt)
            {
                var el = o1Root.GetProperty(propName);
                byte[] msg = System.Text.Encoding.UTF8.GetBytes($"{fmt}|{el.GetProperty("alg").GetString()}|{el.GetProperty("kid").GetString()}|{el.GetProperty("payloadB64").GetString()}");
                AssertEq(HisnCrypto.TryBase64UrlDecode(el.GetProperty("signature").GetString(), out byte[] sig), true, $"O1 {fmt} sig decode");
                AssertEq(HisnCrypto.VerifyRsaPssSha256(o1SrvPem, msg, sig), true, $"O1 {fmt} verified in .NET");
            }
            VerifyO1Env("validHybridLease", "HISN-LEASE-V1");
            VerifyO1Env("validRevocationBundleSeq10", "HISN-REV-V1");
            VerifyO1Env("validSignedDenial", "HISN-DENY-V1");

            // Verify HISN-POP-V1 POST signature
            var popPost = o1Root.GetProperty("popVectors").GetProperty("postRefresh");
            byte[] popMsg = System.Text.Encoding.UTF8.GetBytes(popPost.GetProperty("expectedSigningInput").GetString()!);
            AssertEq(HisnCrypto.TryBase64UrlDecode(popPost.GetProperty("signature").GetString(), out byte[] popSig), true, "O1 PoP sig decode");
            AssertEq(HisnCrypto.VerifyRsaPssSha256(o1DevPem, popMsg, popSig), true, "O1 HISN-POP-V1 POST verified in .NET");

            Console.WriteLine($"[PASS] All {_passed} .NET interop assertions PASSED!");
            return 0;
        }

        private static List<string> ReadStringList(JsonElement parent, string name)
        {
            var list = new List<string>();
            if (parent.TryGetProperty(name, out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                    if (item.GetString() is string s) list.Add(s);
            }
            return list;
        }

        private static void AssertEq<T>(T actual, T expected, string label)
        {
            if (!EqualityComparer<T>.Default.Equals(actual, expected))
                throw new Exception($"ASSERTION FAILED [{label}]: expected '{expected}', got '{actual}'");
            _passed++;
        }
    }
}
