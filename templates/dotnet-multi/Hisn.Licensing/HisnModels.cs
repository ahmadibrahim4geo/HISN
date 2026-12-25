using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Hisn.Licensing
{
    public enum HisnValidationStatus
    {
        NotActivated,
        Activated,
        OwnerUnprotected,
        MissingPublicKey,
        LicenseFileMissing,
        MalformedEnvelope,
        UnsupportedFormat,
        AlgorithmMismatch,
        InvalidKid,
        KeyMismatch,
        KeyRevoked,
        MalformedEncoding,
        InvalidSignature,
        MalformedPayload,
        UnsupportedSchemaVersion,
        ProductMismatch,
        LicenseRevoked,
        UnsupportedHwidVersion,
        MalformedHwid,
        InsufficientHwidSignals,
        UnsupportedHwidPolicy,
        MachineMismatch,
        MalformedTimestamp,
        NotYetValid,
        Expired,
        UnsupportedLicenseType,
        AppVersionTooOld,
        AppMajorVersionExceeded,
        ClockTampered
    }

    public sealed class HisnLicenseEnvelope
    {
        [JsonPropertyName("format")]
        public string Format { get; set; } = string.Empty;

        [JsonPropertyName("alg")]
        public string Alg { get; set; } = string.Empty;

        [JsonPropertyName("kid")]
        public string Kid { get; set; } = string.Empty;

        [JsonPropertyName("payloadB64")]
        public string PayloadB64 { get; set; } = string.Empty;

        [JsonPropertyName("signature")]
        public string Signature { get; set; } = string.Empty;
    }

    public sealed class HisnHwidComponents
    {
        [JsonPropertyName("a")]
        public string? A { get; set; }

        [JsonPropertyName("b")]
        public string? B { get; set; }

        [JsonPropertyName("c")]
        public string? C { get; set; }

        [JsonPropertyName("d")]
        public string? D { get; set; }
    }

    public sealed class HisnCustomerInfo
    {
        [JsonPropertyName("name")]
        public string Name { get; set; } = string.Empty;

        [JsonPropertyName("email")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Email { get; set; }

        [JsonPropertyName("organization")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Organization { get; set; }
    }

    public sealed class HisnLicensePayload
    {
        [JsonPropertyName("schemaVersion")]
        public int SchemaVersion { get; set; }

        [JsonPropertyName("productId")]
        public string ProductId { get; set; } = string.Empty;

        [JsonPropertyName("productName")]
        public string ProductName { get; set; } = string.Empty;

        [JsonPropertyName("publisher")]
        public string Publisher { get; set; } = string.Empty;

        [JsonPropertyName("licenseId")]
        public string LicenseId { get; set; } = string.Empty;

        [JsonPropertyName("licenseType")]
        public string LicenseType { get; set; } = string.Empty;

        [JsonPropertyName("hwidVersion")]
        public string HwidVersion { get; set; } = string.Empty;

        [JsonPropertyName("hwidMatchPolicy")]
        public string HwidMatchPolicy { get; set; } = string.Empty;

        [JsonPropertyName("hwidHash")]
        public string HwidHash { get; set; } = string.Empty;

        [JsonPropertyName("hwidComponents")]
        public HisnHwidComponents? HwidComponents { get; set; }

        [JsonPropertyName("issuedAtUtc")]
        public string IssuedAtUtc { get; set; } = string.Empty;

        [JsonPropertyName("notBeforeUtc")]
        public string NotBeforeUtc { get; set; } = string.Empty;

        [JsonPropertyName("expiresAtUtc")]
        public string? ExpiresAtUtc { get; set; }

        [JsonPropertyName("minAppVersion")]
        public string? MinAppVersion { get; set; }

        [JsonPropertyName("maxAppMajorVersion")]
        public int? MaxAppMajorVersion { get; set; }

        [JsonPropertyName("features")]
        public List<string>? Features { get; set; }

        [JsonPropertyName("edition")]
        public string? Edition { get; set; }

        [JsonPropertyName("customer")]
        public HisnCustomerInfo? Customer { get; set; }

        [JsonPropertyName("notes")]
        public string? Notes { get; set; }
    }

    public sealed class HisnActivationRequestPayload
    {
        [JsonPropertyName("schemaVersion")]
        public int SchemaVersion { get; set; } = 1;

        [JsonPropertyName("productId")]
        public string ProductId { get; set; } = string.Empty;

        [JsonPropertyName("appVersion")]
        public string AppVersion { get; set; } = string.Empty;

        [JsonPropertyName("hwidVersion")]
        public string HwidVersion { get; set; } = "v1";

        [JsonPropertyName("hwidComponents")]
        public HisnHwidComponents HwidComponents { get; set; } = new HisnHwidComponents();

        [JsonPropertyName("nonce")]
        public string Nonce { get; set; } = string.Empty;

        [JsonPropertyName("createdAtUtc")]
        public string CreatedAtUtc { get; set; } = string.Empty;
    }

    public sealed class HisnUnlockPayload
    {
        [JsonPropertyName("schemaVersion")]
        public int SchemaVersion { get; set; } = 1;

        [JsonPropertyName("licenseId")]
        public string LicenseId { get; set; } = string.Empty;

        [JsonPropertyName("hwidComponents")]
        public HisnHwidComponents? HwidComponents { get; set; }

        [JsonPropertyName("nonce")]
        public string Nonce { get; set; } = string.Empty;

        [JsonPropertyName("issuedAtUtc")]
        public string IssuedAtUtc { get; set; } = string.Empty;
    }

    public sealed class VerifiedLicense
    {
        public string Kid { get; }
        public HisnLicensePayload Payload { get; }
        public DateTimeOffset IssuedAtUtc { get; }
        public DateTimeOffset NotBeforeUtc { get; }
        public DateTimeOffset? ExpiresAtUtc { get; }
        public IReadOnlyCollection<string> Features { get; }
        public bool IsPerpetual => string.Equals(Payload.LicenseType, "Perpetual", StringComparison.Ordinal);

        internal VerifiedLicense(
            string kid,
            HisnLicensePayload payload,
            DateTimeOffset issuedAtUtc,
            DateTimeOffset notBeforeUtc,
            DateTimeOffset? expiresAtUtc)
        {
            Kid = kid;
            Payload = payload;
            IssuedAtUtc = issuedAtUtc;
            NotBeforeUtc = notBeforeUtc;
            ExpiresAtUtc = expiresAtUtc;
            Features = new HashSet<string>(payload.Features ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
        }

        public bool HasFeature(string feature)
        {
            if (string.IsNullOrWhiteSpace(feature)) return false;
            foreach (var f in Features)
            {
                if (string.Equals(f, "Full", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(f, feature, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
    }

    public sealed class HisnValidationResult
    {
        public bool IsValid { get; }
        public HisnValidationStatus Status { get; }
        public VerifiedLicense? License { get; }

        private HisnValidationResult(bool isValid, HisnValidationStatus status, VerifiedLicense? license)
        {
            IsValid = isValid;
            Status = status;
            License = license;
        }

        public static HisnValidationResult Success(VerifiedLicense license) =>
            new HisnValidationResult(true, HisnValidationStatus.Activated, license);

        public static HisnValidationResult OwnerBypass() =>
            new HisnValidationResult(true, HisnValidationStatus.OwnerUnprotected, null);

        public static HisnValidationResult Fail(HisnValidationStatus status) =>
            new HisnValidationResult(false, status, null);
    }
}
