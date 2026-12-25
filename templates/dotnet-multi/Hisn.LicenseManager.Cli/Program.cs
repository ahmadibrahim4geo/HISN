using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hisn.Licensing;

namespace Hisn.LicenseManager.Cli
{
    /// <summary>
    /// Owner-only HISN CLI License Manager (.NET 10).
    /// NEVER ship this executable or its adjacent *_LicenseVault to clients.
    /// </summary>
    internal static class Program
    {
        private static readonly byte[] VaultMagic = Encoding.ASCII.GetBytes("HISNVLT1");
        private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        private const int MinPbkdf2Iterations = 600_000;

        public static int Main(string[] args)
        {
            if (args.Length == 0)
            {
                PrintUsage();
                return 1;
            }

            try
            {
                string cmd = args[0].ToLowerInvariant();
                var opts = ParseArgs(args, 1);

                return cmd switch
                {
                    "vault-init" => CmdVaultInit(opts),
                    "issue" => CmdIssue(opts),
                    "unlock" => CmdUnlock(opts),
                    "kid" => CmdKid(opts),
                    _ => PrintUsage()
                };
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[HISN ERROR] {ex.Message}");
                return 2;
            }
        }

        private static int CmdVaultInit(Dictionary<string, string> opts)
        {
            string vaultDir = Require(opts, "--vault");
            string productId = Require(opts, "--product");
            string mode = opts.TryGetValue("--mode", out var m) ? m : "aes256gcm_pbkdf2";
            int keyBits = opts.TryGetValue("--bits", out var b) ? int.Parse(b, CultureInfo.InvariantCulture) : 2048;
            bool force = opts.ContainsKey("--force");

            if (keyBits != 2048 && keyBits != 4096)
                throw new ArgumentException("keyBits must be 2048 or 4096.");

            string privPath = Path.Combine(vaultDir, "private_key.hisnvault");
            if (File.Exists(privPath) && !force)
                throw new InvalidOperationException($"Vault already exists at {vaultDir}. Pass --force ONLY after backing up the prior vault.");

            if (Directory.Exists(vaultDir) && File.Exists(privPath) && force)
            {
                string archive = vaultDir.TrimEnd('\\', '/') + "_replaced_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);
                Directory.Move(vaultDir, archive);
                Console.WriteLine($"Archived prior vault to: {archive}");
            }

            Directory.CreateDirectory(vaultDir);
            Directory.CreateDirectory(Path.Combine(vaultDir, "GeneratedLicenses"));
            Directory.CreateDirectory(Path.Combine(vaultDir, "ActivationMessages"));

            using var rsa = RSA.Create(keyBits);
            byte[] privPem = Encoding.ASCII.GetBytes(rsa.ExportPkcs8PrivateKeyPem());
            string pubPem = rsa.ExportSubjectPublicKeyInfoPem();
            byte[] spkiDer = rsa.ExportSubjectPublicKeyInfo();
            string spkiSha256 = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(spkiDer));
            string kid = spkiSha256.Substring(0, 16);

            try
            {
                object? kdfMeta = null;
                if (mode == "aes256gcm_pbkdf2")
                {
                    string password = ReadVaultPassword(opts);
                    if (password.Length < 12)
                        throw new ArgumentException("Vault password must be at least 12 characters.");
                    byte[] encrypted = EncryptVaultAesGcm(privPem, password, MinPbkdf2Iterations);
                    File.WriteAllBytes(privPath, encrypted);
                    kdfMeta = new { algorithm = "PBKDF2-SHA256", iterations = MinPbkdf2Iterations, saltBytes = 16, nonceBytes = 12, tagBytes = 16 };
                }
                else if (mode == "dpapi_current_user")
                {
                    byte[] entropy = Encoding.UTF8.GetBytes("HISN-VAULT-V1|" + productId);
                    byte[] protectedBytes = ProtectedData.Protect(privPem, entropy, DataProtectionScope.CurrentUser);
                    File.WriteAllBytes(privPath, protectedBytes);
                }
                else
                {
                    throw new ArgumentException("Unsupported mode. Use aes256gcm_pbkdf2 or dpapi_current_user.");
                }

                File.WriteAllText(Path.Combine(vaultDir, "public_key.pem"), pubPem, Encoding.ASCII);

                var meta = new
                {
                    format = "HISN-VAULT-V1",
                    schemaVersion = 1,
                    productId,
                    kid,
                    alg = HisnCrypto.AlgRsaPssSha256,
                    pssSaltLength = HisnCrypto.PssSaltLength,
                    keyBits,
                    encryptionMode = mode,
                    kdf = kdfMeta,
                    privateKeyFile = "private_key.hisnvault",
                    publicKeyFile = "public_key.pem",
                    publicKeySpkiSha256 = spkiSha256,
                    createdAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    warning = "OWNER-ONLY VAULT. NEVER SHARE, COMMIT TO GIT, OR SHIP WITH CLIENT RELEASES."
                };

                File.WriteAllText(
                    Path.Combine(vaultDir, "key_meta.json"),
                    JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }),
                    Utf8NoBom);

                File.WriteAllText(
                    Path.Combine(vaultDir, "README_DO_NOT_SHARE.txt"),
                    $"=== HISN OWNER-ONLY LICENSE VAULT ({productId}) ===\n" +
                    $"Key ID (kid): {kid}\n" +
                    "1. NEVER copy this folder into src/, Git, or client installers.\n" +
                    "2. Back up this folder immediately to 2 offline encrypted locations.\n" +
                    "3. Losing private_key.hisnvault prevents issuing compatible licenses for existing client builds.\n",
                    Encoding.UTF8);

                Console.WriteLine($"[OK] Initialized encrypted HISN vault at {vaultDir} (kid={kid}, mode={mode})");
                return 0;
            }
            finally
            {
                HisnCrypto.ZeroMemory(privPem);
            }
        }

        private static int CmdIssue(Dictionary<string, string> opts)
        {
            string vaultDir = Require(opts, "--vault");
            string reqCode = Require(opts, "--request");
            string customerName = Require(opts, "--customer");
            string customerEmail = opts.TryGetValue("--email", out var em) ? em : string.Empty;
            string productName = opts.TryGetValue("--product-name", out var pn) ? pn : string.Empty;
            string publisher = opts.TryGetValue("--publisher", out var pub) ? pub : "Owner";
            string licType = opts.TryGetValue("--type", out var lt) ? lt : "Perpetual";
            string policy = opts.TryGetValue("--policy", out var pol) ? pol : "anchored_v1";
            string featuresRaw = opts.TryGetValue("--features", out var ft) ? ft : "Full";
            string notes = opts.TryGetValue("--notes", out var nt) ? nt : string.Empty;
            string ext = opts.TryGetValue("--ext", out var ex) ? ex : ".hisnlic";

            string? edition = opts.TryGetValue("--edition", out var ed) ? ed : "Standard";
            if (!string.Equals(policy, "anchored_v1", StringComparison.Ordinal) &&
                !string.Equals(policy, "strict", StringComparison.Ordinal))
                throw new ArgumentException("HWID policy must be anchored_v1 or strict.");

            if (!HisnVerifier.TryParseActivationRequestCode(reqCode, out var req) || req == null)
                throw new InvalidDataException("Invalid HISN-REQ-V1 request code or checksum mismatch.");

            ValidateIssuanceHwidSignals(req.HwidComponents, policy);

            DateTimeOffset now = DateTimeOffset.UtcNow;
            DateTimeOffset? expires = null;
            if (licType == "TimeLimited" || licType == "Trial")
            {
                int days = opts.TryGetValue("--days", out var d) ? int.Parse(d, CultureInfo.InvariantCulture) : 365;
                expires = now.AddDays(days);
            }
            else if (licType != "Perpetual")
            {
                throw new ArgumentException("License type must be Perpetual, TimeLimited, or Trial.");
            }

            using RSA rsa = LoadVaultPrivateKey(vaultDir, opts, out string kid, out string vaultProductId);
            if (!string.Equals(req.ProductId, vaultProductId, StringComparison.Ordinal))
                throw new InvalidOperationException($"Request productId '{req.ProductId}' does not match vault productId '{vaultProductId}'.");

            string licId = $"{req.ProductId.ToUpperInvariant().Replace(".", "")}-{now.Year}-{Guid.NewGuid().ToString("N").Substring(0, 12).ToUpperInvariant()}";
            string compositeInput = $"HISN-HWID-V1|{req.ProductId}|composite|{req.HwidComponents.A ?? ""}|{req.HwidComponents.B ?? ""}|{req.HwidComponents.C ?? ""}|{req.HwidComponents.D ?? ""}";
            string hwidHash = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.UTF8.GetBytes(compositeInput)));

            var payload = new HisnLicensePayload
            {
                SchemaVersion = 1,
                ProductId = req.ProductId,
                ProductName = string.IsNullOrWhiteSpace(productName) ? req.ProductId : productName,
                Publisher = publisher,
                LicenseId = licId,
                LicenseType = licType,
                HwidVersion = "v1",
                HwidMatchPolicy = policy,
                HwidHash = hwidHash,
                HwidComponents = req.HwidComponents,
                IssuedAtUtc = now.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                NotBeforeUtc = now.AddMinutes(-15).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                ExpiresAtUtc = expires?.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                Features = new List<string>(featuresRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)),
                Edition = edition,
                Customer = new HisnCustomerInfo
                {
                    Name = customerName,
                    Email = string.IsNullOrWhiteSpace(customerEmail) ? null : customerEmail
                },
                Notes = notes
            };

            string payloadB64 = HisnCrypto.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
            byte[] signingInput = HisnCrypto.BuildLicenseSigningInput(HisnCrypto.AlgRsaPssSha256, kid, payloadB64);
            byte[] sig = rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            string sigB64 = HisnCrypto.Base64UrlEncode(sig);

            var envelope = new HisnLicenseEnvelope
            {
                Format = HisnCrypto.LicenseFormat,
                Alg = HisnCrypto.AlgRsaPssSha256,
                Kid = kid,
                PayloadB64 = payloadB64,
                Signature = sigB64
            };
            string compact = $"HISN1.{HisnCrypto.CompactAlgCode}.{kid}.{payloadB64}.{sigB64}";

            string genDir = Path.Combine(vaultDir, "GeneratedLicenses");
            string msgDir = Path.Combine(vaultDir, "ActivationMessages");
            Directory.CreateDirectory(genDir);
            Directory.CreateDirectory(msgDir);

            string safeCustomer = SanitizeFileSegment(customerName);
            string filePath = opts.TryGetValue("--out", out var customOut)
                ? customOut
                : Path.Combine(genDir, $"{req.ProductId}_{safeCustomer}_{licType}_{now:yyyyMMdd}_{licId}{ext}");

            File.WriteAllText(filePath, JsonSerializer.Serialize(envelope, new JsonSerializerOptions { WriteIndented = true }), Utf8NoBom);

            string msgPath = Path.Combine(msgDir, $"{licId}_activation.txt");
            File.WriteAllText(msgPath,
                $"=== {payload.ProductName} Activation / تفعيل البرنامج ===\n" +
                $"Customer / العميل: {customerName}\n" +
                $"License ID / رقم الترخيص: {licId}\n" +
                $"Type / النوع: {licType}\n" +
                $"Expires / الانتهاء: {payload.ExpiresAtUtc ?? "Never / دائم"}\n\n" +
                $"Compact Paste Code / كود اللصق السريع:\n{compact}\n",
                Encoding.UTF8);

            string csvPath = Path.Combine(vaultDir, "generated_licenses.csv");
            bool isNew = !File.Exists(csvPath);
            string csvLine = $"{payload.IssuedAtUtc},{licId},{req.ProductId},{EscapeCsv(customerName)},{licType},{policy},{payload.ExpiresAtUtc ?? ""},{kid}";
            if (isNew)
                File.WriteAllText(csvPath, "IssuedAtUtc,LicenseId,ProductId,CustomerName,LicenseType,HwidPolicy,ExpiresAtUtc,Kid\n" + csvLine + "\n", Encoding.UTF8);
            else
                File.AppendAllText(csvPath, csvLine + "\n", Encoding.UTF8);

            Console.WriteLine($"[OK] Issued license: {filePath}");
            Console.WriteLine($"[OK] Activation message: {msgPath}");
            Console.WriteLine($"COMPACT_CODE={compact}");
            return 0;
        }

        private static int CmdUnlock(Dictionary<string, string> opts)
        {
            string vaultDir = Require(opts, "--vault");
            string reqCode = Require(opts, "--request");
            string licenseId = Require(opts, "--license-id");

            if (!HisnVerifier.TryParseActivationRequestCode(reqCode, out var req) || req == null)
                throw new InvalidDataException("Invalid HISN-REQ-V1 request code.");

            using RSA rsa = LoadVaultPrivateKey(vaultDir, opts, out string kid, out _);
            var payload = new HisnUnlockPayload
            {
                SchemaVersion = 1,
                LicenseId = licenseId,
                HwidComponents = req.HwidComponents,
                Nonce = req.Nonce,
                IssuedAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
            };

            string payloadB64 = HisnCrypto.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
            byte[] signingInput = HisnCrypto.BuildUnlockSigningInput(HisnCrypto.AlgRsaPssSha256, kid, payloadB64);
            byte[] sig = rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            string compact = $"HISNU1.{HisnCrypto.CompactAlgCode}.{kid}.{payloadB64}.{HisnCrypto.Base64UrlEncode(sig)}";

            Console.WriteLine($"UNLOCK_CODE={compact}");
            return 0;
        }

        private static int CmdKid(Dictionary<string, string> opts)
        {
            string pubPath = Require(opts, "--public-key");
            string pem = File.ReadAllText(pubPath, Encoding.ASCII);
            Console.WriteLine(HisnCrypto.ComputeKidFromPublicPem(pem));
            return 0;
        }

        private static RSA LoadVaultPrivateKey(string vaultDir, Dictionary<string, string> opts, out string kid, out string productId)
        {
            string metaPath = Path.Combine(vaultDir, "key_meta.json");
            string privPath = Path.Combine(vaultDir, "private_key.hisnvault");
            if (!File.Exists(metaPath) || !File.Exists(privPath))
                throw new FileNotFoundException("Incomplete HISN vault directory.");

            using var metaDoc = JsonDocument.Parse(File.ReadAllText(metaPath, Encoding.UTF8));
            var root = metaDoc.RootElement;
            string mode = root.GetProperty("encryptionMode").GetString() ?? "";
            kid = root.GetProperty("kid").GetString() ?? "";
            productId = root.GetProperty("productId").GetString() ?? "";

            byte[] blob = File.ReadAllBytes(privPath);
            byte[] privPem;
            if (mode == "aes256gcm_pbkdf2")
            {
                string password = ReadVaultPassword(opts);
                privPem = DecryptVaultAesGcm(blob, password);
            }
            else if (mode == "dpapi_current_user")
            {
                byte[] entropy = Encoding.UTF8.GetBytes("HISN-VAULT-V1|" + productId);
                privPem = ProtectedData.Unprotect(blob, entropy, DataProtectionScope.CurrentUser);
            }
            else
            {
                throw new InvalidDataException($"Unsupported vault encryptionMode: {mode}");
            }

            try
            {
                var rsa = RSA.Create();
                rsa.ImportFromPem(Encoding.ASCII.GetString(privPem));
                return rsa;
            }
            finally
            {
                HisnCrypto.ZeroMemory(privPem);
            }
        }

        public static byte[] EncryptVaultAesGcm(byte[] plaintext, string password, int iterations)
        {
            if (iterations < MinPbkdf2Iterations) throw new ArgumentException("PBKDF2 iterations < 600,000");
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] header = new byte[8 + 4 + 16];
            Buffer.BlockCopy(VaultMagic, 0, header, 0, 8);
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8, 4), (uint)iterations);
            Buffer.BlockCopy(salt, 0, header, 12, 16);

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, 32);
            byte[] ct = new byte[plaintext.Length];
            byte[] tag = new byte[16];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Encrypt(nonce, plaintext, ct, tag, header);
                byte[] output = new byte[header.Length + nonce.Length + ct.Length + tag.Length];
                Buffer.BlockCopy(header, 0, output, 0, header.Length);
                Buffer.BlockCopy(nonce, 0, output, header.Length, nonce.Length);
                Buffer.BlockCopy(ct, 0, output, header.Length + nonce.Length, ct.Length);
                Buffer.BlockCopy(tag, 0, output, header.Length + nonce.Length + ct.Length, tag.Length);
                return output;
            }
            finally
            {
                HisnCrypto.ZeroMemory(key);
            }
        }

        public static byte[] DecryptVaultAesGcm(byte[] blob, string password)
        {
            if (blob.Length < 8 + 4 + 16 + 12 + 16) throw new InvalidDataException("Vault blob truncated.");
            for (int i = 0; i < 8; i++)
                if (blob[i] != VaultMagic[i]) throw new InvalidDataException("Invalid HISN vault magic header.");

            uint iterations = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(8, 4));
            if (iterations < MinPbkdf2Iterations) throw new InvalidDataException("PBKDF2 iterations below security floor.");

            byte[] header = blob[..28];
            byte[] salt = blob[12..28];
            byte[] nonce = blob[28..40];
            int ctLen = blob.Length - 40 - 16;
            byte[] ct = blob[40..(40 + ctLen)];
            byte[] tag = blob[(40 + ctLen)..];

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, (int)iterations, HashAlgorithmName.SHA256, 32);
            byte[] plain = new byte[ctLen];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(nonce, ct, tag, plain, header);
                return plain;
            }
            finally
            {
                HisnCrypto.ZeroMemory(key);
            }
        }

        private static Dictionary<string, string> ParseArgs(string[] args, int start)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = start; i < args.Length; i++)
            {
                if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
                if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    dict[args[i]] = args[i + 1];
                    i++;
                }
                else
                {
                    dict[args[i]] = "true";
                }
            }
            return dict;
        }

        private static string ReadVaultPassword(Dictionary<string, string> opts)
        {
            if (opts.ContainsKey("--password-stdin"))
            {
                string? line = Console.In.ReadLine();
                if (string.IsNullOrEmpty(line))
                    throw new ArgumentException("Missing vault password on stdin (--password-stdin).");
                return line;
            }
            string? envPw = Environment.GetEnvironmentVariable("HISN_VAULT_PASSWORD");
            if (!string.IsNullOrEmpty(envPw))
                return envPw;
            return Require(opts, "--password");
        }

        private static void ValidateIssuanceHwidSignals(HisnHwidComponents? c, string policy)
        {
            int count = CountValidSha256Signals(c);
            int required = string.Equals(policy, "strict", StringComparison.Ordinal) ? 4 : 3;
            if (count < required)
                throw new InvalidDataException($"HISN-A03 REJECTED: Request contains only {count} valid HWID signal(s); policy '{policy}' requires at least {required}.");
        }

        private static int CountValidSha256Signals(HisnHwidComponents? c)
        {
            if (c == null) return 0;
            int n = 0;
            if (IsSha256Hex(c.A)) n++;
            if (IsSha256Hex(c.B)) n++;
            if (IsSha256Hex(c.C)) n++;
            if (IsSha256Hex(c.D)) n++;
            return n;
        }

        private static bool IsSha256Hex(string? s)
        {
            if (string.IsNullOrEmpty(s) || s!.Length != 64) return false;
            for (int i = 0; i < 64; i++)
            {
                char ch = s[i];
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
            }
            return true;
        }

        private static string Require(Dictionary<string, string> opts, string key) =>
            opts.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v)
                ? v
                : throw new ArgumentException($"Missing required option: {key}");

        private static string SanitizeFileSegment(string input)
        {
            var sb = new StringBuilder();
            foreach (char c in input)
                sb.Append(char.IsLetterOrDigit(c) ? c : '_');
            string res = sb.ToString().Trim('_');
            return string.IsNullOrEmpty(res) ? "Customer" : res;
        }

        private static string EscapeCsv(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";

        private static int PrintUsage()
        {
            Console.WriteLine("HISN Owner-Only License Manager CLI (v1.0)");
            Console.WriteLine("  vault-init --vault <dir> --product <id> [--mode aes256gcm_pbkdf2|dpapi_current_user] [--password <pw>] [--bits 2048|4096] [--force]");
            Console.WriteLine("  issue      --vault <dir> --request <HISNREQ1...> --customer <name> [--type Perpetual|TimeLimited|Trial] [--days 365] [--policy anchored_v1|strict] [--password <pw>]");
            Console.WriteLine("  unlock     --vault <dir> --request <HISNREQ1...> --license-id <id> [--password <pw>]");
            Console.WriteLine("  kid        --public-key <public_key.pem>");
            return 1;
        }
    }
}
