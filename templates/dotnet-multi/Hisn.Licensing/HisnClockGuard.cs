using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using Microsoft.Win32;

namespace Hisn.Licensing
{
    public interface IHisnClockStore
    {
        bool TryRead(out byte[] data);
        bool Exists();
        void WriteAtomic(byte[] data);
    }

    public sealed class FileClockStore : IHisnClockStore
    {
        private readonly string _path;
        public FileClockStore(string path) => _path = path;

        public bool Exists() => File.Exists(_path);

        public bool TryRead(out byte[] data)
        {
            data = Array.Empty<byte>();
            if (!File.Exists(_path)) return false;
            try { data = File.ReadAllBytes(_path); return data.Length > 0; }
            catch { return false; }
        }

        public void WriteAtomic(byte[] data)
        {
            string? dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllBytes(tmp, data);
            if (File.Exists(_path))
            {
                File.Replace(tmp, _path, null);
            }
            else
            {
                File.Move(tmp, _path);
            }
        }
    }

    public sealed class RegistryClockStore : IHisnClockStore
    {
        private readonly string _subKeyPath;
        private readonly string _valueName;

        public RegistryClockStore(string vendor, string productId, string valueName = "HisnClockState")
        {
            _subKeyPath = $@"Software\{vendor}\{productId}";
            _valueName = valueName;
        }

        public bool Exists()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(_subKeyPath))
                {
                    return key?.GetValue(_valueName) is byte[] b && b.Length > 0;
                }
            }
            catch { return false; }
        }

        public bool TryRead(out byte[] data)
        {
            data = Array.Empty<byte>();
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(_subKeyPath))
                {
                    if (key?.GetValue(_valueName) is byte[] b && b.Length > 0)
                    {
                        data = b;
                        return true;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
            {
                return false;
            }
            return false;
        }

        public void WriteAtomic(byte[] data)
        {
            using (var key = Registry.CurrentUser.CreateSubKey(_subKeyPath))
            {
                key?.SetValue(_valueName, data, RegistryValueKind.Binary);
            }
        }
    }

    internal sealed class ClockWatermarkState
    {
        public string LicenseId { get; set; } = string.Empty;
        public long LastSeenUnixSeconds { get; set; }
        public string[] ConsumedUnlockNonces { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Dual-Store Monotonic Clock Guard for time-limited and trial licenses.
    /// Perpetual licenses with ExpiresAtUtc == null are explicitly exempted.
    /// Uses named Mutex + atomic write + DPAPI protection across two independent stores.
    /// </summary>
    public sealed class HisnClockGuard
    {
        private readonly string _productId;
        private readonly IHisnClockStore _primaryStore;
        private readonly IHisnClockStore _shadowStore;
        private readonly TimeSpan _driftTolerance;
        private readonly long _minPersistIntervalSec;
        private readonly byte[] _entropy;

        public HisnClockGuard(
            string productId,
            IHisnClockStore primaryStore,
            IHisnClockStore shadowStore,
            TimeSpan? driftTolerance = null,
            TimeSpan? minPersistInterval = null)
        {
            _productId = productId;
            _primaryStore = primaryStore;
            _shadowStore = shadowStore;
            _driftTolerance = driftTolerance ?? TimeSpan.FromMinutes(45);
            _minPersistIntervalSec = (long)(minPersistInterval ?? TimeSpan.FromSeconds(60)).TotalSeconds;
            _entropy = Encoding.UTF8.GetBytes("HISN-CLOCK-V1|" + productId);
        }

        public bool CheckAndAdvance(VerifiedLicense license, DateTimeOffset nowUtc)
        {
            if (license.IsPerpetual && !license.ExpiresAtUtc.HasValue)
                return true;

            return RunUnderMutex(() =>
            {
                bool pExists = _primaryStore.Exists();
                bool sExists = _shadowStore.Exists();

                if (!pExists && !sExists)
                {
                    var initial = new ClockWatermarkState
                    {
                        LicenseId = license.Payload.LicenseId,
                        LastSeenUnixSeconds = nowUtc.ToUnixTimeSeconds()
                    };
                    PersistBoth(initial);
                    return true;
                }

                // Fail-Closed if one of the two stores was deleted or tampered
                if (pExists != sExists)
                    return false;

                if (!TryLoadState(_primaryStore, out var pState) || !TryLoadState(_shadowStore, out var sState))
                    return false;

                long maxSeen = Math.Max(pState!.LastSeenUnixSeconds, sState!.LastSeenUnixSeconds);
                long nowUnix = nowUtc.ToUnixTimeSeconds();
                long toleranceSec = (long)_driftTolerance.TotalSeconds;

                if (nowUnix + toleranceSec < maxSeen)
                    return false; // Clock rolled back beyond NTP/DST drift tolerance

                var mergedNonces = MergeNonces(pState.ConsumedUnlockNonces, sState.ConsumedUnlockNonces);
                bool storesOutOfSync = pState.LastSeenUnixSeconds != sState.LastSeenUnixSeconds ||
                                       !string.Equals(pState.LicenseId, license.Payload.LicenseId, StringComparison.Ordinal) ||
                                       !string.Equals(sState.LicenseId, license.Payload.LicenseId, StringComparison.Ordinal) ||
                                       mergedNonces.Length != pState.ConsumedUnlockNonces.Length ||
                                       mergedNonces.Length != sState.ConsumedUnlockNonces.Length;

                // Throttle redundant writes when watermark has barely advanced (still checks rollback/deletion every call)
                if (storesOutOfSync || nowUnix >= maxSeen + _minPersistIntervalSec)
                {
                    var updated = new ClockWatermarkState
                    {
                        LicenseId = license.Payload.LicenseId,
                        LastSeenUnixSeconds = Math.Max(maxSeen, nowUnix),
                        ConsumedUnlockNonces = mergedNonces
                    };
                    PersistBoth(updated);
                }
                return true;
            });
        }

        public bool IsUnlockNonceConsumed(string nonce)
        {
            return RunUnderMutex(() =>
            {
                if (TryLoadState(_primaryStore, out var p) && Contains(p!.ConsumedUnlockNonces, nonce)) return true;
                if (TryLoadState(_shadowStore, out var s) && Contains(s!.ConsumedUnlockNonces, nonce)) return true;
                return false;
            });
        }

        public void ResetAfterVerifiedUnlock(string licenseId, string consumedNonce, DateTimeOffset nowUtc)
        {
            RunUnderMutex(() =>
            {
                string[] existing = Array.Empty<string>();
                if (TryLoadState(_primaryStore, out var p)) existing = MergeNonces(existing, p!.ConsumedUnlockNonces);
                if (TryLoadState(_shadowStore, out var s)) existing = MergeNonces(existing, s!.ConsumedUnlockNonces);
                var withNew = MergeNonces(existing, new[] { consumedNonce });

                var state = new ClockWatermarkState
                {
                    LicenseId = licenseId,
                    LastSeenUnixSeconds = nowUtc.ToUnixTimeSeconds(),
                    ConsumedUnlockNonces = withNew
                };
                PersistBoth(state);
                return true;
            });
        }

        private bool TryLoadState(IHisnClockStore store, out ClockWatermarkState? state)
        {
            state = null;
            if (!store.TryRead(out byte[] protectedBytes)) return false;
            try
            {
                byte[] plain = ProtectedData.Unprotect(protectedBytes, _entropy, DataProtectionScope.CurrentUser);
                try
                {
                    state = JsonSerializer.Deserialize<ClockWatermarkState>(plain);
                    return state != null && state.LastSeenUnixSeconds > 0;
                }
                finally
                {
                    HisnCrypto.ZeroMemory(plain);
                }
            }
            catch
            {
                return false;
            }
        }

        private void PersistBoth(ClockWatermarkState state)
        {
            byte[] plain = JsonSerializer.SerializeToUtf8Bytes(state);
            try
            {
                byte[] protectedBytes = ProtectedData.Protect(plain, _entropy, DataProtectionScope.CurrentUser);
                _primaryStore.WriteAtomic(protectedBytes);
                _shadowStore.WriteAtomic(protectedBytes);
            }
            finally
            {
                HisnCrypto.ZeroMemory(plain);
            }
        }

        private bool RunUnderMutex(Func<bool> action)
        {
            string safeName = "Local\\HISN_CLK_" + HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.UTF8.GetBytes(_productId))).Substring(0, 16);
            using (var mutex = new Mutex(false, safeName))
            {
                bool acquired = false;
                try
                {
                    try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(5)); }
                    catch (AbandonedMutexException) { acquired = true; }
                    if (!acquired) return false;
                    return action();
                }
                finally
                {
                    if (acquired) mutex.ReleaseMutex();
                }
            }
        }

        private static bool Contains(string[] arr, string val)
        {
            for (int i = 0; i < arr.Length; i++)
                if (string.Equals(arr[i], val, StringComparison.Ordinal)) return true;
            return false;
        }

        private static string[] MergeNonces(string[] a, string[] b)
        {
            var set = new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
            foreach (var x in a) if (!string.IsNullOrEmpty(x)) set.Add(x);
            foreach (var x in b) if (!string.IsNullOrEmpty(x)) set.Add(x);
            var list = new string[set.Count];
            set.CopyTo(list);
            return list;
        }
    }
}
