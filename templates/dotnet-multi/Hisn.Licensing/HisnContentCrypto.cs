using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Hisn.Licensing
{
    /// <summary>
    /// HISN v1.2 Content Protection Profile:
    /// Per-file AES-256-GCM with fresh 96-bit CSPRNG nonce, 128-bit auth tag,
    /// and mandatory AAD = UTF8(productId|schemaVersion|normalizedLogicalPath)
    /// to prevent file-swapping attacks. Decrypts strictly in memory (zero temp files).
    /// Supports .NET 8/10 (native AesGcm) and .NET Framework 4.8 (Windows CNG bcrypt.dll P/Invoke).
    /// </summary>
    public static class HisnContentCrypto
    {
        private static readonly byte[] ContentMagic = Encoding.ASCII.GetBytes("HISNCNT1");
        public const int KeySizeBytes = 32;
        public const int NonceSizeBytes = 12;
        public const int TagSizeBytes = 16;

        public static string NormalizeLogicalPath(string logicalPath)
        {
            if (string.IsNullOrWhiteSpace(logicalPath))
                throw new ArgumentException("Logical path is required for AAD binding.", nameof(logicalPath));
            return logicalPath.Trim().Replace('\\', '/').TrimStart('/').ToLowerInvariant();
        }

        public static byte[] BuildAad(string productId, string logicalPath, int schemaVersion = 1)
        {
            if (string.IsNullOrWhiteSpace(productId))
                throw new ArgumentException("productId is required.", nameof(productId));
            string normPath = NormalizeLogicalPath(logicalPath);
            return Encoding.UTF8.GetBytes($"{productId}|{schemaVersion}|{normPath}");
        }

        public static byte[] EncryptAsset(byte[] key, byte[] plaintext, string productId, string logicalPath, int schemaVersion = 1)
        {
            if (key == null || key.Length != KeySizeBytes)
                throw new ArgumentException("AES-256 key must be exactly 32 bytes.", nameof(key));
            if (plaintext == null)
                throw new ArgumentNullException(nameof(plaintext));

            byte[] nonce = new byte[NonceSizeBytes];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(nonce);
            }

            byte[] aad = BuildAad(productId, logicalPath, schemaVersion);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[TagSizeBytes];

#if NET8_0_OR_GREATER
            using (var aes = new AesGcm(key, TagSizeBytes))
            {
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            }
#else
            CngAesGcmEncrypt(key, nonce, aad, plaintext, ciphertext, tag);
#endif

            byte[] output = new byte[ContentMagic.Length + NonceSizeBytes + TagSizeBytes + ciphertext.Length];
            int offset = 0;
            Buffer.BlockCopy(ContentMagic, 0, output, offset, ContentMagic.Length); offset += ContentMagic.Length;
            Buffer.BlockCopy(nonce, 0, output, offset, NonceSizeBytes); offset += NonceSizeBytes;
            Buffer.BlockCopy(tag, 0, output, offset, TagSizeBytes); offset += TagSizeBytes;
            Buffer.BlockCopy(ciphertext, 0, output, offset, ciphertext.Length);
            return output;
        }

        public static byte[] DecryptAsset(byte[] key, byte[] encryptedBlob, string productId, string logicalPath, int schemaVersion = 1)
        {
            if (key == null || key.Length != KeySizeBytes)
                throw new ArgumentException("AES-256 key must be exactly 32 bytes.", nameof(key));
            int headerLen = ContentMagic.Length + NonceSizeBytes + TagSizeBytes;
            if (encryptedBlob == null || encryptedBlob.Length < headerLen)
                throw new CryptographicException("Encrypted content blob is truncated.");

            for (int i = 0; i < ContentMagic.Length; i++)
            {
                if (encryptedBlob[i] != ContentMagic[i])
                    throw new CryptographicException("Invalid HISN content magic header.");
            }

            byte[] nonce = new byte[NonceSizeBytes];
            byte[] tag = new byte[TagSizeBytes];
            int ctLen = encryptedBlob.Length - headerLen;
            byte[] ciphertext = new byte[ctLen];
            Buffer.BlockCopy(encryptedBlob, ContentMagic.Length, nonce, 0, NonceSizeBytes);
            Buffer.BlockCopy(encryptedBlob, ContentMagic.Length + NonceSizeBytes, tag, 0, TagSizeBytes);
            Buffer.BlockCopy(encryptedBlob, headerLen, ciphertext, 0, ctLen);

            byte[] aad = BuildAad(productId, logicalPath, schemaVersion);
            byte[] plaintext = new byte[ctLen];

#if NET8_0_OR_GREATER
            using (var aes = new AesGcm(key, TagSizeBytes))
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            }
#else
            CngAesGcmDecrypt(key, nonce, aad, ciphertext, tag, plaintext);
#endif
            return plaintext;
        }

        public static MemoryStream DecryptAssetToMemoryStream(byte[] key, byte[] encryptedBlob, string productId, string logicalPath, int schemaVersion = 1)
        {
            byte[] plain = DecryptAsset(key, encryptedBlob, productId, logicalPath, schemaVersion);
            return new MemoryStream(plain, writable: false);
        }

        public static byte[] ExtractNonce(byte[] encryptedBlob)
        {
            if (encryptedBlob == null || encryptedBlob.Length < ContentMagic.Length + NonceSizeBytes)
                throw new ArgumentException("Invalid encrypted blob.");
            byte[] nonce = new byte[NonceSizeBytes];
            Buffer.BlockCopy(encryptedBlob, ContentMagic.Length, nonce, 0, NonceSizeBytes);
            return nonce;
        }

#if !NET8_0_OR_GREATER
        // --- Windows CNG (bcrypt.dll) AES-256-GCM P/Invoke for .NET Framework 4.8 ---
        private const int StatusSuccess = 0;
        private const int BcryptAuthInfoVersion = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
        {
            public int cbSize;
            public int dwInfoVersion;
            public IntPtr pbNonce;
            public int cbNonce;
            public IntPtr pbAuthData;
            public int cbAuthData;
            public IntPtr pbTag;
            public int cbTag;
            public IntPtr pbMacContext;
            public int cbMacContext;
            public int cbAAD;
            public long cbData;
            public int dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptOpenAlgorithmProvider(out IntPtr phAlgorithm, string pszAlgId, string? pszImplementation, uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, int cbInput, uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptGenerateSymmetricKey(IntPtr hAlgorithm, out IntPtr phKey, IntPtr pbKeyObject, int cbKeyObject, byte[] pbSecret, int cbSecret, uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptDestroyKey(IntPtr hKey);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptEncrypt(IntPtr hKey, byte[] pbInput, int cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[]? pbIV, int cbIV, byte[] pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptDecrypt(IntPtr hKey, byte[] pbInput, int cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[]? pbIV, int cbIV, byte[] pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

        private static void CngAesGcmEncrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext, byte[] ciphertext, byte[] tag)
        {
            CngAesGcmCore(encrypt: true, key, nonce, aad, plaintext, ciphertext, tag);
        }

        private static void CngAesGcmDecrypt(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext, byte[] tag, byte[] plaintext)
        {
            CngAesGcmCore(encrypt: false, key, nonce, aad, ciphertext, plaintext, tag);
        }

        private static void CngAesGcmCore(bool encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input, byte[] output, byte[] tag)
        {
            IntPtr hAlg = IntPtr.Zero;
            IntPtr hKey = IntPtr.Zero;
            GCHandle hNonce = default;
            GCHandle hAad = default;
            GCHandle hTag = default;
            try
            {
                int st = BCryptOpenAlgorithmProvider(out hAlg, "AES", null, 0);
                if (st != StatusSuccess) throw new CryptographicException($"BCryptOpenAlgorithmProvider failed: 0x{st:X8}");

                byte[] gcmMode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
                st = BCryptSetProperty(hAlg, "ChainingMode", gcmMode, gcmMode.Length, 0);
                if (st != StatusSuccess) throw new CryptographicException($"BCryptSetProperty(GCM) failed: 0x{st:X8}");

                st = BCryptGenerateSymmetricKey(hAlg, out hKey, IntPtr.Zero, 0, key, key.Length, 0);
                if (st != StatusSuccess) throw new CryptographicException($"BCryptGenerateSymmetricKey failed: 0x{st:X8}");

                hNonce = GCHandle.Alloc(nonce, GCHandleType.Pinned);
                hTag = GCHandle.Alloc(tag, GCHandleType.Pinned);
                IntPtr aadPtr = IntPtr.Zero;
                if (aad.Length > 0)
                {
                    hAad = GCHandle.Alloc(aad, GCHandleType.Pinned);
                    aadPtr = hAad.AddrOfPinnedObject();
                }

                var info = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
                {
                    cbSize = Marshal.SizeOf(typeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)),
                    dwInfoVersion = BcryptAuthInfoVersion,
                    pbNonce = hNonce.AddrOfPinnedObject(),
                    cbNonce = nonce.Length,
                    pbAuthData = aadPtr,
                    cbAuthData = aad.Length,
                    pbTag = hTag.AddrOfPinnedObject(),
                    cbTag = tag.Length
                };

                st = encrypt
                    ? BCryptEncrypt(hKey, input, input.Length, ref info, null, 0, output, output.Length, out _, 0)
                    : BCryptDecrypt(hKey, input, input.Length, ref info, null, 0, output, output.Length, out _, 0);

                if (st != StatusSuccess)
                {
                    HisnCrypto.ZeroMemory(output);
                    throw new CryptographicException($"AES-256-GCM {(encrypt ? "encryption" : "authentication/decryption")} failed (0x{st:X8}).");
                }
            }
            finally
            {
                if (hAad.IsAllocated) hAad.Free();
                if (hTag.IsAllocated) hTag.Free();
                if (hNonce.IsAllocated) hNonce.Free();
                if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
                if (hAlg != IntPtr.Zero) BCryptCloseAlgorithmProvider(hAlg, 0);
            }
        }
#endif
    }
}
