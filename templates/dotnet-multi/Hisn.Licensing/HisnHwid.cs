using System;
using System.Collections.Generic;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Hisn.Licensing
{
    public sealed class HisnHwidProfile
    {
        public string HwidVersion { get; } = "v1";
        public HisnHwidComponents Components { get; }
        public int AvailableCount { get; }
        public string HwidHash { get; }
        public string DisplayCode { get; }

        public HisnHwidProfile(HisnHwidComponents components, int availableCount, string hwidHash, string displayCode)
        {
            Components = components;
            AvailableCount = availableCount;
            HwidHash = hwidHash;
            DisplayCode = displayCode;
        }
    }

    public static class HisnHwid
    {
        private static readonly Regex Sha256HexRegex = new Regex("^[0-9a-f]{64}$", RegexOptions.Compiled);
        private static readonly Regex NonAlnumRegex = new Regex("[^a-z0-9]", RegexOptions.Compiled);

        private static readonly HashSet<string> OemPlaceholders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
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
            "0123456789"
        };

        public static string? NormalizeSignal(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string collapsed = string.Join(" ", raw!.Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
            if (collapsed.Length == 0) return null;
            if (OemPlaceholders.Contains(collapsed)) return null;

            string alnum = NonAlnumRegex.Replace(collapsed.ToLowerInvariant(), string.Empty);
            if (alnum.Length < 4) return null;

            bool allSame = true;
            for (int i = 1; i < alnum.Length; i++)
            {
                if (alnum[i] != alnum[0]) { allSame = false; break; }
            }
            if (allSame) return null;

            return collapsed.ToUpperInvariant();
        }

        public static string? HashComponent(string productId, string slot, string? rawValue)
        {
            if (slot != "a" && slot != "b" && slot != "c" && slot != "d")
                throw new ArgumentException("Slot must be a, b, c, or d.", nameof(slot));

            string? normalized = NormalizeSignal(rawValue);
            if (normalized == null) return null;

            byte[] material = Encoding.UTF8.GetBytes($"HISN-HWID-V1|{productId}|{slot}|{normalized}");
            return HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(material));
        }

        public static HisnHwidProfile BuildProfile(string productId, string? rawA, string? rawB, string? rawC, string? rawD)
        {
            var comp = new HisnHwidComponents
            {
                A = HashComponent(productId, "a", rawA),
                B = HashComponent(productId, "b", rawB),
                C = HashComponent(productId, "c", rawC),
                D = HashComponent(productId, "d", rawD)
            };

            int available = 0;
            if (comp.A != null) available++;
            if (comp.B != null) available++;
            if (comp.C != null) available++;
            if (comp.D != null) available++;

            string compositeInput = $"HISN-HWID-V1|{productId}|composite|{comp.A ?? ""}|{comp.B ?? ""}|{comp.C ?? ""}|{comp.D ?? ""}";
            string hwidHash = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.UTF8.GetBytes(compositeInput)));
            string display = $"HISN-V1-{hwidHash.Substring(0, 4).ToUpperInvariant()}-{hwidHash.Substring(4, 4).ToUpperInvariant()}-{hwidHash.Substring(8, 4).ToUpperInvariant()}-{hwidHash.Substring(12, 4).ToUpperInvariant()}";

            return new HisnHwidProfile(comp, available, hwidHash, display);
        }

        public static HisnHwidProfile CollectCurrentWindowsProfile(string productId)
        {
            string? a = QuerySmbiosOrBaseboard();
            string? b = QueryWindowsMachineGuid();
            string? c = QueryWmiFirst("SELECT ProcessorId FROM Win32_Processor", "ProcessorId");
            string? d = QueryWmiFirst("SELECT SerialNumber FROM Win32_DiskDrive WHERE Index=0", "SerialNumber");
            return BuildProfile(productId, a, b, c, d);
        }

        public static (bool Matched, HisnValidationStatus Status) Match(
            HisnHwidComponents? issued,
            HisnHwidComponents? current,
            string policy)
        {
            if (issued == null || current == null)
                return (false, HisnValidationStatus.MalformedHwid);

            bool hasA = IsValidHash(issued.A);
            bool hasB = IsValidHash(issued.B);
            bool hasC = IsValidHash(issued.C);
            bool hasD = IsValidHash(issued.D);
            int issuedCount = (hasA ? 1 : 0) + (hasB ? 1 : 0) + (hasC ? 1 : 0) + (hasD ? 1 : 0);

            if (issuedCount < 3)
                return (false, HisnValidationStatus.InsufficientHwidSignals);

            bool mA = hasA && IsValidHash(current.A) && HisnCrypto.FixedTimeEqualsAscii(issued.A, current.A);
            bool mB = hasB && IsValidHash(current.B) && HisnCrypto.FixedTimeEqualsAscii(issued.B, current.B);
            bool mC = hasC && IsValidHash(current.C) && HisnCrypto.FixedTimeEqualsAscii(issued.C, current.C);
            bool mD = hasD && IsValidHash(current.D) && HisnCrypto.FixedTimeEqualsAscii(issued.D, current.D);

            if (string.Equals(policy, "strict", StringComparison.Ordinal))
            {
                if (issuedCount != 4)
                    return (false, HisnValidationStatus.InsufficientHwidSignals);
                return (mA && mB && mC && mD)
                    ? (true, HisnValidationStatus.Activated)
                    : (false, HisnValidationStatus.MachineMismatch);
            }

            if (string.Equals(policy, "anchored_v1", StringComparison.Ordinal))
            {
                if (!hasA)
                {
                    return (mB && mC && mD)
                        ? (true, HisnValidationStatus.Activated)
                        : (false, HisnValidationStatus.MachineMismatch);
                }

                int otherMatches = (mB ? 1 : 0) + (mC ? 1 : 0) + (mD ? 1 : 0);
                if ((mA && otherMatches >= 1) || (mB && mC && mD))
                    return (true, HisnValidationStatus.Activated);

                return (false, HisnValidationStatus.MachineMismatch);
            }

            return (false, HisnValidationStatus.UnsupportedHwidPolicy);
        }

        private static bool IsValidHash(string? value) =>
            !string.IsNullOrEmpty(value) && Sha256HexRegex.IsMatch(value!);

        private static string? QuerySmbiosOrBaseboard()
        {
            string? uuid = QueryWmiFirst("SELECT UUID FROM Win32_ComputerSystemProduct", "UUID");
            if (NormalizeSignal(uuid) != null) return uuid;
            return QueryWmiFirst("SELECT SerialNumber FROM Win32_BaseBoard", "SerialNumber");
        }

        private static string? QueryWindowsMachineGuid()
        {
            try
            {
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                {
                    return key?.GetValue("MachineGuid")?.ToString();
                }
            }
            catch
            {
                return null;
            }
        }

        private static string? QueryWmiFirst(string wql, string property)
        {
            try
            {
                var options = new EnumerationOptions { Timeout = TimeSpan.FromSeconds(2), ReturnImmediately = true };
                using (var searcher = new ManagementObjectSearcher(new ManagementScope(@"root\cimv2"), new ObjectQuery(wql), options))
                using (var results = searcher.Get())
                {
                    foreach (var obj in results)
                    {
                        using (obj)
                        {
                            string? val = obj[property]?.ToString();
                            if (!string.IsNullOrWhiteSpace(val)) return val;
                        }
                    }
                }
            }
            catch
            {
                // Non-fatal: fallback handled by 4-signal profile (minimum 3 valid required)
            }
            return null;
        }
    }
}
