using System;
using System.Collections.Generic;
using System.IO;

namespace Hisn.Licensing
{
    /// <summary>
    /// Thread-safe service-layer Feature Guard (place in Core/Application services, not only on UI buttons).
    /// Compile-time HISN_CLIENT_PROTECTED is default; HISN_OWNER_UNPROTECTED requires explicit build opt-in.
    /// </summary>
    public sealed class HisnFeatureGuard
    {
        private readonly object _sync = new object();
        private readonly HisnVerifier _verifier;
        private readonly HisnClockGuard _clockGuard;
        private readonly string _licenseFilePath;
        private readonly Func<HisnHwidComponents> _hwidProvider;
        private readonly Func<DateTimeOffset> _clockProvider;

        private VerifiedLicense? _cachedLicense;
        private DateTime _cachedFileWriteUtc;

        public HisnFeatureGuard(
            string embeddedPublicKeyPem,
            string productId,
            string appVersion,
            string vendorFolder,
            string licenseFileName = "license.hisnlic",
            Func<HisnHwidComponents>? hwidProvider = null,
            Func<DateTimeOffset>? clockProvider = null,
            IEnumerable<string>? revokedKids = null,
            IEnumerable<string>? revokedLicenseIds = null)
        {
            _verifier = new HisnVerifier(embeddedPublicKeyPem, productId, appVersion, revokedKids, revokedLicenseIds);
            string appDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                vendorFolder,
                productId);
            Directory.CreateDirectory(appDataDir);
            _licenseFilePath = Path.Combine(appDataDir, licenseFileName);
            _clockGuard = new HisnClockGuard(
                productId,
                new FileClockStore(Path.Combine(appDataDir, ".hisn_clock")),
                new RegistryClockStore(vendorFolder, productId));
            _hwidProvider = hwidProvider ?? (() => HisnHwid.CollectCurrentWindowsProfile(productId).Components);
            _clockProvider = clockProvider ?? (() => DateTimeOffset.UtcNow);
        }

        public string LicenseFilePath => _licenseFilePath;

        public HisnValidationResult EnsureAllowed(string? requiredFeature = null)
        {
#if HISN_OWNER_UNPROTECTED && !HISN_CLIENT_PROTECTED
            return HisnValidationResult.OwnerBypass();
#else
            lock (_sync)
            {
                if (!File.Exists(_licenseFilePath))
                    return HisnValidationResult.Fail(HisnValidationStatus.LicenseFileMissing);

                DateTime lastWrite = File.GetLastWriteTimeUtc(_licenseFilePath);
                DateTimeOffset now = _clockProvider();

                if (_cachedLicense == null || lastWrite != _cachedFileWriteUtc)
                {
                    string raw = File.ReadAllText(_licenseFilePath);
                    var fresh = _verifier.VerifyLicense(raw, _hwidProvider(), now, _clockGuard);
                    if (!fresh.IsValid)
                    {
                        _cachedLicense = null;
                        return fresh;
                    }
                    _cachedLicense = fresh.License;
                    _cachedFileWriteUtc = lastWrite;
                }

                return HisnVerifier.ValidateNow(_cachedLicense, now, requiredFeature, _clockGuard);
            }
#endif
        }

        public HisnValidationResult ImportLicenseText(string licenseText)
        {
            lock (_sync)
            {
                DateTimeOffset now = _clockProvider();
                var check = _verifier.VerifyLicense(licenseText, _hwidProvider(), now, _clockGuard);
                if (!check.IsValid) return check;

                string tmp = _licenseFilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                File.WriteAllText(tmp, licenseText);
                if (File.Exists(_licenseFilePath))
                    File.Replace(tmp, _licenseFilePath, null);
                else
                    File.Move(tmp, _licenseFilePath);

                _cachedLicense = check.License;
                _cachedFileWriteUtc = File.GetLastWriteTimeUtc(_licenseFilePath);
                return check;
            }
        }
    }
}
