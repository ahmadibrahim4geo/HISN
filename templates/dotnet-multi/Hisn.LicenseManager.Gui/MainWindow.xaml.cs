using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Hisn.Licensing;

namespace Hisn.LicenseManager.Gui
{
    /// <summary>
    /// Owner-Only WPF License Manager Template (HISN v1.1).
    /// Deliberately has NO "Generate New Key Pair" button (HISN-A08) to prevent accidental key rotation.
    /// Uses AppContext.BaseDirectory (single-file safe) to locate the adjacent *_LicenseVault.
    /// </summary>
    public partial class MainWindow : Window
    {
        private static readonly byte[] VaultMagic = Encoding.ASCII.GetBytes("HISNVLT1");
        private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        private const int MinPbkdf2Iterations = 600_000;
        private string? _vaultDir;
        private string _kid = string.Empty;
        private string _productId = string.Empty;
        private string _encryptionMode = string.Empty;
        private bool _isArabic;

        public MainWindow()
        {
            InitializeComponent();
            DetectAdjacentVault();
        }

        private void DetectAdjacentVault()
        {
            string baseDir = AppContext.BaseDirectory;
            foreach (string dir in Directory.GetDirectories(baseDir, "*_LicenseVault"))
            {
                string metaPath = Path.Combine(dir, "key_meta.json");
                string privPath = Path.Combine(dir, "private_key.hisnvault");
                if (File.Exists(metaPath) && File.Exists(privPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(metaPath, Encoding.UTF8));
                    _vaultDir = dir;
                    _kid = doc.RootElement.GetProperty("kid").GetString() ?? "";
                    _productId = doc.RootElement.GetProperty("productId").GetString() ?? "";
                    _encryptionMode = doc.RootElement.GetProperty("encryptionMode").GetString() ?? "";
                    VaultStatusText.Text = $"Vault Loaded: {_productId} | kid={_kid} | mode={_encryptionMode}";
                    return;
                }
            }
            VaultStatusText.Text = "No encrypted *_LicenseVault found beside this executable. Initialize via Initialize-HisnVault.ps1 or restore backup.";
        }

        private void LangToggleBtn_Click(object sender, RoutedEventArgs e)
        {
            _isArabic = !_isArabic;
            FlowDirection = _isArabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
            TitleText.Text = _isArabic ? "مدير تراخيص حِصْن (خاص بالمالك فقط)" : "HISN Owner License Manager (Owner-Only)";
            VaultPwLabel.Text = _isArabic ? "كلمة سر الخزنة (لخزنات AES-256-GCM):" : "Vault Password (if AES-256-GCM vault):";
            RequestLabel.Text = _isArabic ? "كود طلب التفعيل من العميل (HISNREQ1...):" : "Customer Request Code (HISNREQ1...):";
            CustomerNameLabel.Text = _isArabic ? "اسم العميل:" : "Customer Name:";
            CustomerEmailLabel.Text = _isArabic ? "البريد الإلكتروني للعميل:" : "Customer Email:";
            LicenseTypeLabel.Text = _isArabic ? "نوع الترخيص:" : "License Type:";
            DaysLabel.Text = _isArabic ? "المدة بالأيام:" : "Duration (Days):";
            PolicyLabel.Text = _isArabic ? "سياسة العتاد (HWID):" : "HWID Policy:";
            NotesLabel.Text = _isArabic ? "ملاحظات (موقَّعة تشفيريًا):" : "Notes (Signed):";
            UnlockLicenseIdLabel.Text = _isArabic ? "رقم الترخيص (لفك قفل الساعة HISN-UNLOCK-V1 فقط):" : "License ID (Only for Clock Unlock HISN-UNLOCK-V1):";
            OutputLabel.Text = _isArabic ? "الكود المضغوط المُولَّد (HISN1 / HISNU1):" : "Generated Compact Code (HISN1 / HISNU1):";
            IssueLicenseBtn.Content = _isArabic ? "إصدار ترخيص" : "Issue License";
            IssueUnlockBtn.Content = _isArabic ? "إصدار فك قفل الساعة" : "Issue Clock Unlock";
            CopyCodeBtn.Content = _isArabic ? "نسخ الكود" : "Copy Code";
            OpenVaultBtn.Content = _isArabic ? "فتح مجلد الخزنة" : "Open Vault Folder";
        }

        private void IssueLicenseBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (string.IsNullOrEmpty(_vaultDir))
                    throw new InvalidOperationException("No encrypted vault loaded beside executable.");

                if (!HisnVerifier.TryParseActivationRequestCode(RequestBox.Text, out var req) || req == null)
                    throw new InvalidDataException("Invalid HISN-REQ-V1 code or checksum mismatch.");

                if (!string.Equals(req.ProductId, _productId, StringComparison.Ordinal))
                    throw new InvalidOperationException($"Request product '{req.ProductId}' does not match vault product '{_productId}'.");

                string customer = CustomerNameBox.Text.Trim();
                if (string.IsNullOrEmpty(customer))
                    throw new ArgumentException("Customer name is required.");

                string licType = ((ComboBoxItem)LicenseTypeCombo.SelectedItem).Content?.ToString() ?? "Perpetual";
                string policy = ((ComboBoxItem)PolicyCombo.SelectedItem).Content?.ToString() ?? "anchored_v1";
                ValidateIssuanceHwidSignals(req.HwidComponents, policy);
                DateTimeOffset now = DateTimeOffset.UtcNow;
                DateTimeOffset? expires = null;
                if (licType == "TimeLimited" || licType == "Trial")
                {
                    if (!int.TryParse(DaysBox.Text.Trim(), out int days) || days <= 0)
                        throw new ArgumentException("Duration days must be a positive integer.");
                    expires = now.AddDays(days);
                }

                using RSA rsa = LoadPrivateKey();
                string licId = $"{_productId.ToUpperInvariant().Replace(".", "")}-{now.Year}-{Guid.NewGuid().ToString("N").Substring(0, 12).ToUpperInvariant()}";
                string compInput = $"HISN-HWID-V1|{_productId}|composite|{req.HwidComponents.A ?? ""}|{req.HwidComponents.B ?? ""}|{req.HwidComponents.C ?? ""}|{req.HwidComponents.D ?? ""}";
                string hwidHash = HisnCrypto.ToLowerHex(HisnCrypto.ComputeSha256(Encoding.UTF8.GetBytes(compInput)));

                var payload = new HisnLicensePayload
                {
                    SchemaVersion = 1,
                    ProductId = _productId,
                    ProductName = _productId,
                    Publisher = "Owner",
                    LicenseId = licId,
                    LicenseType = licType,
                    HwidVersion = "v1",
                    HwidMatchPolicy = policy,
                    HwidHash = hwidHash,
                    HwidComponents = req.HwidComponents,
                    IssuedAtUtc = now.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    NotBeforeUtc = now.AddMinutes(-15).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    ExpiresAtUtc = expires?.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    Features = new List<string> { "Full" },
                    Customer = new HisnCustomerInfo
                    {
                        Name = customer,
                        Email = string.IsNullOrWhiteSpace(CustomerEmailBox.Text) ? null : CustomerEmailBox.Text.Trim()
                    },
                    Notes = NotesBox.Text.Trim()
                };

                string payloadB64 = HisnCrypto.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
                byte[] msg = HisnCrypto.BuildLicenseSigningInput(HisnCrypto.AlgRsaPssSha256, _kid, payloadB64);
                string sigB64 = HisnCrypto.Base64UrlEncode(rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
                string compact = $"HISN1.{HisnCrypto.CompactAlgCode}.{_kid}.{payloadB64}.{sigB64}";

                var env = new HisnLicenseEnvelope
                {
                    Format = HisnCrypto.LicenseFormat,
                    Alg = HisnCrypto.AlgRsaPssSha256,
                    Kid = _kid,
                    PayloadB64 = payloadB64,
                    Signature = sigB64
                };

                string genDir = Path.Combine(_vaultDir!, "GeneratedLicenses");
                string msgDir = Path.Combine(_vaultDir!, "ActivationMessages");
                Directory.CreateDirectory(genDir);
                Directory.CreateDirectory(msgDir);

                File.WriteAllText(Path.Combine(genDir, $"{licId}.hisnlic"), JsonSerializer.Serialize(env, new JsonSerializerOptions { WriteIndented = true }), Utf8NoBom);
                File.WriteAllText(Path.Combine(msgDir, $"{licId}_activation.txt"), $"License ID: {licId}\nCompact Code:\n{compact}\n", Encoding.UTF8);
                string csvPath = Path.Combine(_vaultDir!, "generated_licenses.csv");
                string csvLine = $"{payload.IssuedAtUtc},{licId},{_productId},\"{customer.Replace("\"", "\"\"")}\",{licType},{policy},{payload.ExpiresAtUtc ?? ""},{_kid}\n";
                if (!File.Exists(csvPath))
                    File.WriteAllText(csvPath, "IssuedAtUtc,LicenseId,ProductId,CustomerName,LicenseType,HwidPolicy,ExpiresAtUtc,Kid\n" + csvLine, Encoding.UTF8);
                else
                    File.AppendAllText(csvPath, csvLine, Encoding.UTF8);

                OutputBox.Text = compact;
                MessageBox.Show($"License {licId} issued and saved in GeneratedLicenses/.", "HISN", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "HISN Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void IssueUnlockBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (string.IsNullOrEmpty(_vaultDir))
                    throw new InvalidOperationException("No encrypted vault loaded beside executable.");
                if (!HisnVerifier.TryParseActivationRequestCode(RequestBox.Text, out var req) || req == null)
                    throw new InvalidDataException("Invalid HISN-REQ-V1 code or checksum mismatch.");
                string licenseId = UnlockLicenseIdBox.Text.Trim();
                if (licenseId.Length < 8)
                    throw new ArgumentException("Valid License ID (>= 8 chars) is required for HISN-UNLOCK-V1.");
                ValidateIssuanceHwidSignals(req.HwidComponents, "anchored_v1");

                using RSA rsa = LoadPrivateKey();
                var payload = new HisnUnlockPayload
                {
                    SchemaVersion = 1,
                    LicenseId = licenseId,
                    HwidComponents = req.HwidComponents,
                    Nonce = req.Nonce,
                    IssuedAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
                };
                string payloadB64 = HisnCrypto.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
                byte[] msg = HisnCrypto.BuildUnlockSigningInput(HisnCrypto.AlgRsaPssSha256, _kid, payloadB64);
                string sigB64 = HisnCrypto.Base64UrlEncode(rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
                string compact = $"HISNU1.{HisnCrypto.CompactAlgCode}.{_kid}.{payloadB64}.{sigB64}";

                OutputBox.Text = compact;
                MessageBox.Show($"Single-use clock unlock token generated for {licenseId}.", "HISN", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "HISN Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static void ValidateIssuanceHwidSignals(HisnHwidComponents? c, string policy)
        {
            int count = 0;
            if (IsSha256Hex(c?.A)) count++;
            if (IsSha256Hex(c?.B)) count++;
            if (IsSha256Hex(c?.C)) count++;
            if (IsSha256Hex(c?.D)) count++;
            int required = string.Equals(policy, "strict", StringComparison.Ordinal) ? 4 : 3;
            if (count < required)
                throw new InvalidDataException($"HISN-A03 REJECTED: Request contains only {count} valid HWID signal(s); policy '{policy}' requires at least {required}.");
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

        private RSA LoadPrivateKey()
        {
            byte[] blob = File.ReadAllBytes(Path.Combine(_vaultDir!, "private_key.hisnvault"));
            byte[] privPem;
            if (_encryptionMode == "dpapi_current_user")
            {
                byte[] entropy = Encoding.UTF8.GetBytes("HISN-VAULT-V1|" + _productId);
                privPem = ProtectedData.Unprotect(blob, entropy, DataProtectionScope.CurrentUser);
            }
            else if (_encryptionMode == "aes256gcm_pbkdf2")
            {
                string pw = VaultPasswordBox.Password;
                if (string.IsNullOrEmpty(pw)) throw new InvalidOperationException("Enter vault password.");
                privPem = DecryptAesGcmVault(blob, pw);
            }
            else
            {
                throw new InvalidDataException($"Unsupported encryption mode: {_encryptionMode}");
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

        private static byte[] DecryptAesGcmVault(byte[] blob, string password)
        {
            if (blob.Length < 56) throw new InvalidDataException("Vault blob truncated.");
            for (int i = 0; i < 8; i++)
                if (blob[i] != VaultMagic[i]) throw new InvalidDataException("Invalid HISN vault header.");
            uint iterations = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(8, 4));
            if (iterations < MinPbkdf2Iterations) throw new InvalidDataException("PBKDF2 iterations < 600,000.");

            byte[] header = blob[..28];
            byte[] salt = blob[12..28];
            byte[] nonce = blob[28..40];
            int ctLen = blob.Length - 56;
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

        private void CopyCodeBtn_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(OutputBox.Text))
                Clipboard.SetText(OutputBox.Text);
        }

        private void OpenVaultBtn_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(_vaultDir) && Directory.Exists(_vaultDir))
            {
                Process.Start(new ProcessStartInfo { FileName = _vaultDir, UseShellExecute = true });
            }
        }
    }
}
