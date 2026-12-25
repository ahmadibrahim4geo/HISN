using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Hisn.Licensing
{
    /// <summary>
    /// Unified RSA-PSS-SHA256 (MGF1-SHA256, saltLength=32), Base64Url, SPKI DER kid,
    /// and constant-time comparison primitives across net48 (via RSACng), net8, and net10.
    /// Zero external cryptographic package dependencies.
    /// </summary>
    public static class HisnCrypto
    {
        public const string LicenseFormat = "HISN-LIC-V1";
        public const string UnlockFormat = "HISN-UNLOCK-V1";
        public const string AlgRsaPssSha256 = "RSAPSS-SHA256";
        public const string CompactAlgCode = "RP256";
        public const int PssSaltLength = 32;

        public static string Base64UrlEncode(byte[] data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            return Convert.ToBase64String(data)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }

        public static bool TryBase64UrlDecode(string? token, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (string.IsNullOrEmpty(token)) return false;
            if (token!.IndexOf('=') >= 0) return false; // Strictly unpadded Base64Url

            for (int i = 0; i < token.Length; i++)
            {
                char c = token[i];
                bool ok = (c >= 'A' && c <= 'Z') ||
                          (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') ||
                          c == '-' || c == '_';
                if (!ok) return false;
            }

            string padded = token.Replace('-', '+').Replace('_', '/');
            int mod = padded.Length % 4;
            if (mod == 1) return false;
            if (mod == 2) padded += "==";
            else if (mod == 3) padded += "=";

            try
            {
                bytes = Convert.FromBase64String(padded);
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        public static byte[] ComputeSha256(byte[] data)
        {
#if NET8_0_OR_GREATER
            return SHA256.HashData(data);
#else
            using (var sha = SHA256.Create())
            {
                return sha.ComputeHash(data);
            }
#endif
        }

        public static string ToLowerHex(byte[] data)
        {
            var sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static byte[] ExtractSpkiDerFromPublicPem(string publicKeyPem)
        {
            if (string.IsNullOrWhiteSpace(publicKeyPem))
                throw new ArgumentException("Public key PEM is empty.", nameof(publicKeyPem));

            const string header = "-----BEGIN PUBLIC KEY-----";
            const string footer = "-----END PUBLIC KEY-----";
            int start = publicKeyPem.IndexOf(header, StringComparison.Ordinal);
            int end = publicKeyPem.IndexOf(footer, StringComparison.Ordinal);
            if (start < 0 || end < 0 || end <= start)
                throw new FormatException("Expected SubjectPublicKeyInfo PEM (BEGIN PUBLIC KEY).");

            string body = publicKeyPem.Substring(start + header.Length, end - (start + header.Length));
            var sb = new StringBuilder(body.Length);
            for (int i = 0; i < body.Length; i++)
            {
                if (!char.IsWhiteSpace(body[i])) sb.Append(body[i]);
            }
            return Convert.FromBase64String(sb.ToString());
        }

        public static string ComputeKidFromPublicPem(string publicKeyPem)
        {
            byte[] spkiDer = ExtractSpkiDerFromPublicPem(publicKeyPem);
            return ComputeKidFromSpkiDer(spkiDer);
        }

        public static string ComputeKidFromSpkiDer(byte[] spkiDer)
        {
            return ToLowerHex(ComputeSha256(spkiDer)).Substring(0, 16);
        }

        public static byte[] BuildLicenseSigningInput(string alg, string kid, string payloadB64)
        {
            return Encoding.UTF8.GetBytes($"{LicenseFormat}|{alg}|{kid}|{payloadB64}");
        }

        public static byte[] BuildUnlockSigningInput(string alg, string kid, string payloadB64)
        {
            return Encoding.UTF8.GetBytes($"{UnlockFormat}|{alg}|{kid}|{payloadB64}");
        }

        /// <summary>
        /// Verifies an RSA-PSS-SHA256 (MGF1-SHA256, saltLength=32) signature using
        /// RSA.Create() on .NET 8/10 and RSACng (never RSACryptoServiceProvider) on net48.
        /// </summary>
        public static bool VerifyRsaPssSha256(string publicKeyPem, byte[] message, byte[] signature)
        {
            if (string.IsNullOrWhiteSpace(publicKeyPem) || message == null || signature == null)
                return false;

            try
            {
                byte[] spkiDer = ExtractSpkiDerFromPublicPem(publicKeyPem);
#if NET8_0_OR_GREATER
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(spkiDer, out int bytesRead);
                if (bytesRead != spkiDer.Length) return false;
                return rsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
#else
                // On .NET Framework 4.8, RSACryptoServiceProvider does NOT support PSS;
                // RSACng natively supports RSA-PSS-SHA256 (MGF1-SHA256, saltLength=32).
                var parameters = ParseRsaSpkiDer(spkiDer);
                using (var rsa = new RSACng())
                {
                    rsa.ImportParameters(parameters);
                    return rsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                }
#endif
            }
            catch
            {
                return false;
            }
        }

        public static bool FixedTimeEqualsAscii(string? a, string? b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            byte[] ba = Encoding.ASCII.GetBytes(a);
            byte[] bb = Encoding.ASCII.GetBytes(b);
            return FixedTimeEquals(ba, bb);
        }

        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
#if NET8_0_OR_GREATER
            return CryptographicOperations.FixedTimeEquals(a, b);
#else
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
#endif
        }

        /// <summary>
        /// Best-effort memory zeroing (documented in THREAT_MODEL.md as limited defense-in-depth).
        /// </summary>
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void ZeroMemory(byte[]? buffer)
        {
            if (buffer == null || buffer.Length == 0) return;
#if NET8_0_OR_GREATER
            CryptographicOperations.ZeroMemory(buffer);
#else
            Array.Clear(buffer, 0, buffer.Length);
#endif
        }

#if !NET8_0_OR_GREATER
        // Minimal strict ASN.1 DER parser for RSA SubjectPublicKeyInfo (RFC 5280 / PKCS#1) for net48.
        private static readonly byte[] RsaOid = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };

        private static RSAParameters ParseRsaSpkiDer(byte[] der)
        {
            int pos = 0;
            ReadTagAndLength(der, ref pos, 0x30); // outer SEQUENCE

            int algLen = ReadTagAndLength(der, ref pos, 0x30); // AlgorithmIdentifier SEQUENCE
            int algEnd = pos + algLen;
            if (algLen < RsaOid.Length) throw new FormatException("Invalid AlgorithmIdentifier.");
            for (int i = 0; i < RsaOid.Length; i++)
            {
                if (der[pos + i] != RsaOid[i]) throw new FormatException("Only rsaEncryption OID is supported.");
            }
            pos = algEnd;

            int bitStrLen = ReadTagAndLength(der, ref pos, 0x03); // BIT STRING
            if (bitStrLen < 2 || der[pos] != 0x00) throw new FormatException("Invalid SPKI BIT STRING.");
            pos++; // skip unused bits byte

            ReadTagAndLength(der, ref pos, 0x30); // RSAPublicKey SEQUENCE
            byte[] modulus = ReadPositiveInteger(der, ref pos);
            byte[] exponent = ReadPositiveInteger(der, ref pos);

            if (pos != der.Length) throw new FormatException("Trailing bytes in SPKI DER.");
            return new RSAParameters { Modulus = modulus, Exponent = exponent };
        }

        private static int ReadTagAndLength(byte[] data, ref int pos, byte expectedTag)
        {
            if (pos >= data.Length || data[pos++] != expectedTag)
                throw new FormatException($"Expected ASN.1 tag 0x{expectedTag:X2}.");
            if (pos >= data.Length) throw new FormatException("Truncated ASN.1 length.");
            int first = data[pos++];
            if ((first & 0x80) == 0) return first;
            int count = first & 0x7F;
            if (count == 0 || count > 4 || pos + count > data.Length)
                throw new FormatException("Invalid ASN.1 length.");
            int length = 0;
            for (int i = 0; i < count; i++)
            {
                length = (length << 8) | data[pos++];
            }
            if (pos + length > data.Length) throw new FormatException("ASN.1 length exceeds buffer.");
            return length;
        }

        private static byte[] ReadPositiveInteger(byte[] data, ref int pos)
        {
            int len = ReadTagAndLength(data, ref pos, 0x02);
            int start = pos;
            pos += len;
            while (len > 1 && data[start] == 0x00)
            {
                start++;
                len--;
            }
            var result = new byte[len];
            Buffer.BlockCopy(data, start, result, 0, len);
            return result;
        }
#endif
    }
}
