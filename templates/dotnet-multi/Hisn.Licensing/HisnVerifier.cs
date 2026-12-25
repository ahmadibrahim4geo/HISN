using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Hisn.Licensing
{
    /// <summary>
    /// Sealed Fail-Closed verifier for HISN-LIC-V1, HISN1 compact codes,
    /// HISN-REQ-V1 requests, and HISN-UNLOCK-V1 single-use unlock tokens.
    /// Public key is immutable after construction (no runtime setters).
    /// </summary>
    public sealed class HisnVerifier
    {
        private static readonly Regex KidRegex = new Regex("^[0-9a-f]{16}$", RegexOptions.Compiled);
        private static readonly Regex WhitespaceRegex = new Regex("\\s+", RegexOptions.Compiled);

        private readonly string _publicKeyPem;
        private readonly string _expectedKid;
        private readonly string _expectedProductId;
        private readonly string _appVersion;
        private readonly HashSet<string> _revokedKids;
        private readonly HashSet<string> _revokedLicenseIds;

        public HisnVerifier(
            string publicKeyPem,
            string expectedProductId,
            string appVersion = "1.0.0",
            IEnumerable<string>? revokedKids = null,
            IEnumerable<string>? revokedLicenseIds = null)
        {
            _publicKeyPem = publicKeyPem ?? string.Empty;
            _expectedProductId = expectedProductId ?? string.Empty;
            _appVersion = appVersion ?? "1.0.0";
            _revokedKids = new HashSet<string>(revokedKids ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            _revokedLicenseIds = new HashSet<string>(revokedLicenseIds ?? Array.Empty<string>(), StringComparer.Ordinal);

            try
            {
                _expectedKid = string.IsNullOrWhiteSpace(_publicKeyPem)
                    ? string.Empty
                    : HisnCrypto.ComputeKidFromPublicPem(_publicKeyPem);
            }
            catch
            {
                _expectedKid = string.Empty;
            }
        }

        public HisnValidationResult VerifyLicense(
            string rawInput,
            HisnHwidComponents currentHwid,
            DateTimeOffset nowUtc,
            HisnClockGuard? clockGuard = null)
        {
            if (string.IsNullOrWhiteSpace(_publicKeyPem) || string.IsNullOrEmpty(_expectedKid))
                return HisnValidationResult.Fail(HisnValidationStatus.MissingPublicKey);

            if (!TryParseEnvelope(rawInput, out var env))
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedEnvelope);

            if (!string.Equals(env!.Format, HisnCrypto.LicenseFormat, StringComparison.Ordinal))
                return HisnValidationResult.Fail(HisnValidationStatus.UnsupportedFormat);

            if (!string.Equals(env.Alg, HisnCrypto.AlgRsaPssSha256, StringComparison.Ordinal))
                return HisnValidationResult.Fail(HisnValidationStatus.AlgorithmMismatch);

            if (string.IsNullOrEmpty(env.Kid) || !KidRegex.IsMatch(env.Kid))
                return HisnValidationResult.Fail(HisnValidationStatus.InvalidKid);

            if (_revokedKids.Contains(env.Kid))
                return HisnValidationResult.Fail(HisnValidationStatus.KeyRevoked);

            if (!HisnCrypto.FixedTimeEqualsAscii(env.Kid, _expectedKid))
                return HisnValidationResult.Fail(HisnValidationStatus.KeyMismatch);

            if (!HisnCrypto.TryBase64UrlDecode(env.PayloadB64, out byte[] payloadBytes) ||
                !HisnCrypto.TryBase64UrlDecode(env.Signature, out byte[] sigBytes))
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedEncoding);

            byte[] signingInput = HisnCrypto.BuildLicenseSigningInput(env.Alg, env.Kid, env.PayloadB64);
            if (!HisnCrypto.VerifyRsaPssSha256(_publicKeyPem, signingInput, sigBytes))
                return HisnValidationResult.Fail(HisnValidationStatus.InvalidSignature);

            HisnLicensePayload? payload;
            try
            {
                payload = JsonSerializer.Deserialize<HisnLicensePayload>(payloadBytes);
            }
            catch
            {
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);
            }

            if (payload == null)
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);

            if (payload.SchemaVersion != 1)
                return HisnValidationResult.Fail(HisnValidationStatus.UnsupportedSchemaVersion);

            if (!string.Equals(payload.ProductId, _expectedProductId, StringComparison.Ordinal))
                return HisnValidationResult.Fail(HisnValidationStatus.ProductMismatch);

            if (string.IsNullOrWhiteSpace(payload.LicenseId) || payload.LicenseId.Length < 8)
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);

            if (_revokedLicenseIds.Contains(payload.LicenseId))
                return HisnValidationResult.Fail(HisnValidationStatus.LicenseRevoked);

            if (!string.Equals(payload.HwidVersion, "v1", StringComparison.Ordinal))
                return HisnValidationResult.Fail(HisnValidationStatus.UnsupportedHwidVersion);

            var hwMatch = HisnHwid.Match(payload.HwidComponents, currentHwid, payload.HwidMatchPolicy);
            if (!hwMatch.Matched)
                return HisnValidationResult.Fail(hwMatch.Status);

            if (!TryParseUtc(payload.IssuedAtUtc, out var issuedUtc) ||
                !TryParseUtc(payload.NotBeforeUtc, out var notBeforeUtc))
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedTimestamp);

            DateTimeOffset? expiresUtc = null;
            if (string.Equals(payload.LicenseType, "Perpetual", StringComparison.Ordinal))
            {
                if (!string.IsNullOrEmpty(payload.ExpiresAtUtc))
                    return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);
            }
            else if (string.Equals(payload.LicenseType, "TimeLimited", StringComparison.Ordinal) ||
                     string.Equals(payload.LicenseType, "Trial", StringComparison.Ordinal))
            {
                if (string.IsNullOrEmpty(payload.ExpiresAtUtc) || !TryParseUtc(payload.ExpiresAtUtc!, out var exp))
                    return HisnValidationResult.Fail(HisnValidationStatus.MalformedTimestamp);
                expiresUtc = exp;
            }
            else
            {
                return HisnValidationResult.Fail(HisnValidationStatus.UnsupportedLicenseType);
            }

            if (!string.IsNullOrEmpty(payload.MinAppVersion) && CompareSemVer(_appVersion, payload.MinAppVersion!) < 0)
                return HisnValidationResult.Fail(HisnValidationStatus.AppVersionTooOld);

            if (payload.MaxAppMajorVersion.HasValue)
            {
                string[] appParts = _appVersion.Split('.');
                if (appParts.Length == 0 || !int.TryParse(appParts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int currentMajor))
                    return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);
                if (currentMajor > payload.MaxAppMajorVersion.Value)
                    return HisnValidationResult.Fail(HisnValidationStatus.AppMajorVersionExceeded);
            }

            if (payload.Features == null || payload.Features.Count == 0)
                return HisnValidationResult.Fail(HisnValidationStatus.MalformedPayload);

            var verified = new VerifiedLicense(env.Kid, payload, issuedUtc, notBeforeUtc, expiresUtc);
            return ValidateNow(verified, nowUtc, requiredFeature: null, clockGuard: clockGuard);
        }

        /// <summary>
        /// Lightweight runtime gate called before every protected operation without re-running RSA.
        /// Checks notBeforeUtc, expiresAtUtc, dual-store clock guard, and optional feature entitlement.
        /// </summary>
        public static HisnValidationResult ValidateNow(
            VerifiedLicense? license,
            DateTimeOffset nowUtc,
            string? requiredFeature = null,
            HisnClockGuard? clockGuard = null)
        {
            if (license == null)
                return HisnValidationResult.Fail(HisnValidationStatus.NotActivated);

            if (nowUtc < license.NotBeforeUtc)
                return HisnValidationResult.Fail(HisnValidationStatus.NotYetValid);

            if (license.ExpiresAtUtc.HasValue && nowUtc > license.ExpiresAtUtc.Value)
                return HisnValidationResult.Fail(HisnValidationStatus.Expired);

            if (clockGuard != null && !clockGuard.CheckAndAdvance(license, nowUtc))
                return HisnValidationResult.Fail(HisnValidationStatus.ClockTampered);

            if (!string.IsNullOrWhiteSpace(requiredFeature) && !license.HasFeature(requiredFeature!))
                return HisnValidationResult.Fail(HisnValidationStatus.NotActivated);

            return HisnValidationResult.Success(license);
        }

        public bool TryVerifyAndApplyUnlock(
            string compactUnlockCode,
            string expectedLicenseId,
            HisnHwidComponents currentHwid,
            string expectedNonce,
            HisnClockGuard clockGuard,
            DateTimeOffset nowUtc,
            string hwidPolicy = "anchored_v1")
        {
            if (string.IsNullOrWhiteSpace(_publicKeyPem) || string.IsNullOrEmpty(_expectedKid))
                return false;
            if (string.IsNullOrWhiteSpace(compactUnlockCode)) return false;

            string cleaned = WhitespaceRegex.Replace(compactUnlockCode.Trim(), string.Empty);
            string[] parts = cleaned.Split('.');
            if (parts.Length != 5 || !string.Equals(parts[0], "HISNU1", StringComparison.Ordinal))
                return false;
            if (!string.Equals(parts[1], HisnCrypto.CompactAlgCode, StringComparison.Ordinal))
                return false;
            if (_revokedKids.Contains(parts[2]))
                return false;
            if (!HisnCrypto.FixedTimeEqualsAscii(parts[2], _expectedKid))
                return false;
            if (!HisnCrypto.TryBase64UrlDecode(parts[3], out byte[] payloadBytes) ||
                !HisnCrypto.TryBase64UrlDecode(parts[4], out byte[] sigBytes))
                return false;

            byte[] msg = HisnCrypto.BuildUnlockSigningInput(HisnCrypto.AlgRsaPssSha256, parts[2], parts[3]);
            if (!HisnCrypto.VerifyRsaPssSha256(_publicKeyPem, msg, sigBytes))
                return false;

            HisnUnlockPayload? payload;
            try
            {
                payload = JsonSerializer.Deserialize<HisnUnlockPayload>(payloadBytes);
            }
            catch (JsonException)
            {
                return false;
            }
            if (payload == null || payload.SchemaVersion != 1) return false;
            if (!string.Equals(payload.LicenseId, expectedLicenseId, StringComparison.Ordinal)) return false;
            if (!HisnCrypto.FixedTimeEqualsAscii(payload.Nonce, expectedNonce)) return false;
            if (clockGuard.IsUnlockNonceConsumed(payload.Nonce)) return false;

            var hw = HisnHwid.Match(payload.HwidComponents, currentHwid, hwidPolicy);
            if (!hw.Matched) return false;

            clockGuard.ResetAfterVerifiedUnlock(expectedLicenseId, payload.Nonce, nowUtc);
            return true;
        }

        public static string CreateActivationRequestCode(
            string productId,
            string appVersion,
            HisnHwidComponents hwidComponents,
            string? nonce = null,
            DateTimeOffset? createdAtUtc = null)
        {
            byte[] nonceBytes = new byte[18];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(nonceBytes);
            }

            var req = new HisnActivationRequestPayload
            {
                SchemaVersion = 1,
                ProductId = productId,
                AppVersion = appVersion,
                HwidVersion = "v1",
                HwidComponents = hwidComponents,
                Nonce = nonce ?? HisnCrypto.Base64UrlEncode(nonceBytes),
                CreatedAtUtc = (createdAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
            };

            string payloadB64 = HisnCrypto.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(req));
            string check = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.ASCII.GetBytes(payloadB64))).Substring(0, 8);
            return $"HISNREQ1.{payloadB64}.{check}";
        }

        public static bool TryParseActivationRequestCode(string code, out HisnActivationRequestPayload? payload)
        {
            payload = null;
            if (string.IsNullOrWhiteSpace(code)) return false;
            string cleaned = WhitespaceRegex.Replace(code.Trim(), string.Empty);
            string[] parts = cleaned.Split('.');
            if (parts.Length != 3 || !string.Equals(parts[0], "HISNREQ1", StringComparison.Ordinal))
                return false;

            string expectedCheck = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.ASCII.GetBytes(parts[1]))).Substring(0, 8);
            if (!HisnCrypto.FixedTimeEqualsAscii(parts[2].ToLowerInvariant(), expectedCheck))
                return false;

            if (!HisnCrypto.TryBase64UrlDecode(parts[1], out byte[] bytes)) return false;
            try
            {
                payload = JsonSerializer.Deserialize<HisnActivationRequestPayload>(bytes);
                return payload != null && payload.SchemaVersion == 1;
            }
            catch
            {
                return false;
            }
        }

        private static bool TryParseEnvelope(string rawInput, out HisnLicenseEnvelope? envelope)
        {
            envelope = null;
            if (string.IsNullOrWhiteSpace(rawInput)) return false;
            string trimmed = rawInput.Trim();

            if (trimmed.StartsWith("{", StringComparison.Ordinal))
            {
                try
                {
                    using (var doc = JsonDocument.Parse(trimmed))
                    {
                        if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
                        int count = 0;
                        foreach (var prop in doc.RootElement.EnumerateObject())
                        {
                            count++;
                            if (prop.Name != "format" && prop.Name != "alg" && prop.Name != "kid" &&
                                prop.Name != "payloadB64" && prop.Name != "signature")
                                return false;
                        }
                        if (count != 5) return false;
                    }
                    envelope = JsonSerializer.Deserialize<HisnLicenseEnvelope>(trimmed);
                    return envelope != null;
                }
                catch
                {
                    return false;
                }
            }

            string cleaned = WhitespaceRegex.Replace(trimmed, string.Empty);
            string[] parts = cleaned.Split('.');
            if (parts.Length != 5 || !string.Equals(parts[0], "HISN1", StringComparison.Ordinal))
                return false;

            string alg = string.Equals(parts[1], HisnCrypto.CompactAlgCode, StringComparison.Ordinal)
                ? HisnCrypto.AlgRsaPssSha256
                : parts[1];

            envelope = new HisnLicenseEnvelope
            {
                Format = HisnCrypto.LicenseFormat,
                Alg = alg,
                Kid = parts[2],
                PayloadB64 = parts[3],
                Signature = parts[4]
            };
            return true;
        }

        private static bool TryParseUtc(string iso, out DateTimeOffset dto)
        {
            return DateTimeOffset.TryParse(
                iso,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out dto);
        }

        private static int CompareSemVer(string current, string minimum)
        {
            int[] Parse(string s)
            {
                var p = s.Split('.');
                return new[]
                {
                    p.Length > 0 && int.TryParse(p[0], out int a) ? a : 0,
                    p.Length > 1 && int.TryParse(p[1], out int b) ? b : 0,
                    p.Length > 2 && int.TryParse(p[2], out int c) ? c : 0
                };
            }
            var x = Parse(current);
            var y = Parse(minimum);
            for (int i = 0; i < 3; i++)
            {
                if (x[i] != y[i]) return x[i].CompareTo(y[i]);
            }
            return 0;
        }
    }
}
