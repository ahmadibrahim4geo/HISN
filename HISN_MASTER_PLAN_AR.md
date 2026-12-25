# خطة بناء مهارة حِصْن | HISN (الإصدار 2.1 — مراجعة التوافق والنطاق)
## Hardening, Identity, Security & Network-aware Licensing — منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها

> [!IMPORTANT]
> **الهدف الاستراتيجي:** بناء مهارة هندسية متكاملة ومُختبَرة عبر اللغات داخل `D:\My Software\Skills\HISN` تمكّن أي وكيل ذكي (Antigravity / OpenCode / Claude / Cursor) من **تصميم، وتنفيذ، وفحص، وإصلاح، وتغليف** أنظمة حماية وترخيص البرمجيات المرتبطة بالجهاز أوفلاين (`Hardware-Locked Offline Licensing`) بمعيار أمني موحّد يعالج كافة العيوب الواقعية المكتشفة في المشاريع المرجعية، مع متجهات اختبار ذهبية (`test-vectors/`) تثبت التوافق البايتي بين .NET وPython وNode.js وPowerShell.

---

## 1. هوية المهارة ونطاقها وبيئة التشغيل

| البند | القيمة المعتمدة (v2.1) |
|---|---|
| **الاسم العربي / الإنجليزي** | حِصْن \| **HISN** — منظومة تحصين البرمجيات وتأمينها وإدارة تراخيصها |
| **الاختصار** | **H**ardening, **I**dentity, **S**ecurity & **N**etwork-aware Licensing<br>• **H — Hardening:** تحصين البرمجيات<br>• **I — Identity:** التحقق من هوية الجهاز والمستخدم<br>• **S — Security:** الأمن البرمجي وفحص الثغرات<br>• **N — Network-aware Licensing:** إدارة التراخيص والتفعيل مع الاتصال بالإنترنت أو بدونه |
| **الاسم الوظيفي** | Software Hardening, Security Auditing & Network-aware Licensing |
| **الاسم البرمجي (Skill Slug)** | `hisn` (مع وصف ثنائي اللغة AR/EN وكلمات تفعيل صريحة وحدود "لا تستخدم عندما...") |
| **النموذج الأساسي** | Hardware-Locked Offline Licensing (دائم / مؤقت / تجريبي، موقّع رقميًا، بدون إنترنت) |
| **خوارزمية V1 الموحدة** | **`RSA-PSS-SHA256`** بمفتاح 2048 بت (4096 اختياريًا)، مع **`MGF1-SHA256` و`saltLength = 32` إلزاميًا** في كل المنصات. .NET وNode.js يستخدمان المكتبات المدمجة (**`RSACng`** على `net48`)، وPython يعتمد على حزمة `cryptography`. في Node يُمرَّر `saltLength: 32` صراحةً، وفي Python `salt_length=32`. تُؤجَّل `Ed25519` إلى ملف تعريف اختياري لاحق. |
| **مصفوفة .NET والمنصات** | **المستوى الأول:**<br>• `.NET 10 LTS` (الافتراضي لتطبيقات WPF/WinForms الحديثة — لأن .NET 8 خرج من الدعم في نوفمبر 2026)<br>• **Multi-Target للإضافات (`net48;net8.0-windows;net10.0-windows`):** AutoCAD 2021–2024 على `net48`، و2025–2026 على `net8.0-windows` (تُختبر قبل وبعد تحديث Autodesk إلى .NET 10)، وAutoCAD 2027 على `net10.0-windows`<br>**المستوى الثاني (يُدعم ويُختبر في v1.1):**<br>• `Python 3.10+` (Desktop / QGIS / CLI)<br>• `Node.js / Electron` (عبر `node:crypto` المدمج بلا اعتماديات إضافية) |
| **بيئة التحقق الفعلية** | `.NET SDK 10.0.300 / 9.0.318` + `Python 3.14.7` + `Node.js v26.7.0` + `PowerShell` |
| **الترقية المستقبلية** | عقد جاهز للتوسع إلى Hybrid/Online أو Floating/Revocation لاحقًا دون كسر التراخيص الأوفلاين |

---

## 2. مصفوفة العيوب المكتشفة وحلولها الهندسية الإلزامية في HISN

تم رصد **12 فئة من العيوب الواقعية** من الفحص الفعلي لكود `SmartGully` و`Atlas` و`Smart Plot PDF` ومراجعة التصميم. كل عيب منها يتحول في **HISN** إلى **قاعدة إلزامية + قاعدة تدقيق مرقّمة (`HISN-A01` .. `HISN-A12`) في `hisn_audit.py`**:

| القاعدة | العيب المكتشف / المخاطرة | المصدر | الحل الهندسي الإلزامي في **HISN v2.1** |
|---|---|---|---|
| **HISN-A01** | **مفاتيح خاصة غير مشفرة فعليًا** (`private_key.enc` مجرد Base64 لـ XML؛ `private_key.pem` نص صريح؛ `private_key.xml` داخل `src/`) | Smart Plot PDF / Atlas / SmartGully | تشفير حقيقي إلزامي لخزنة المفتاح الخاص (**Windows DPAPI** محليًا أو **AES-256-GCM + PBKDF2-SHA256 ≥ 600,000** للنسخ المحمولة والنسخ الاحتياطي) بترويسة صريحة `HISN-VAULT-V1`. **حظر مطلق** لوجود المفتاح الخاص داخل `src/` أو Git مع `.gitignore` إلزامي. تصفير الذاكرة (`CryptographicOperations.ZeroMemory`) مع توثيق صريح أنه تخفيف محدود وليس ضمانًا ضد GC أو dumps بصلاحيات مدير. |
| **HISN-A02** | **تجاوز التحقق أو عدم إعادة التحقق (Fail-Open)** (حالة `IsActivated` بـ XOR ثابت بدون إعادة تحقق RSA؛ تجاوز التحقق عند فراغ `_publicKeyPem`؛ تجاهل `ProductId` و`IsExpired`) | Atlas | سياسة **Fail-Closed المطلقة**: أي نقص أو تلف في المفتاح العام أو الملف أو البصمة أو الإصدار = رفض فوري. التحقق التشفيري الكامل يتم عند بدء التشغيل وعند تغيير الملف ويُنتج كائنًا غير قابل للتعديل `VerifiedLicense`، وتُستدعى `ValidateNow()` (زمن + صلاحيات + ClockGuard) أمام كل بوابة محمية دون إعادة عبء RSA المتكرر. |
| **HISN-A03** | **معرّف جهاز ضعيف أو هش ينكسر مع المستخدم الشرعي** | الثلاثة + المراجعة | معيار **`HISN-HWID-V1`** بأربع إشارات مستقلة ومُرشَّحة من قيم OEM الوهمية: (a) SMBIOS UUID / BaseBoard Serial، (b) MachineGuid، (c) CPU Signature، (d) Primary OS Disk Serial. السياسة الافتراضية **`anchored_v1`**: يُقبل الجهاز إذا تطابقت (a) ومعها واحدة على الأقل من الباقي، أو تطابقت (b+c+d) معًا (تغيير اللوحة). خيار **`strict`** يشترط الأربع. لا يصدر ترخيص بأقل من 3 إشارات متاحة، وإذا غابت (a) عند الإصدار يُشترط تطابق (b+c+d). `hwidHash` للعرض والتدقيق فقط ولا يدخل في مطابقة `anchored_v1`. الإشارات الخام لا تغادر الجهاز ولا تُسجَّل. |
| **HISN-A04** | **تطبيع تشفيري هش وحقول غير موقّعة أو مساران غير متطابقين للملف والكود المضغوط** (إهمال `Notes` أو `StartDate`؛ `Environment.NewLine`؛ محلل `IndexOf`؛ ربط بـ `\|`؛ كود مضغوط بلا `alg`/`kid`) | الثلاثة + المراجعة | **مواصفة واحدة مغلقة لصيغتي الملف والكود المضغوط (`HISN-LIC-V1`):**<br>• ملف JSON: `{ "format": "HISN-LIC-V1", "alg": "RSAPSS-SHA256", "kid": "<16hex>", "payloadB64": "...", "signature": "..." }`<br>• كود لصق مضغوط (لواتساب/إيميل): **`HISN1.<algCode>.<kid>.<payloadB64>.<sigB64>`** (حيث `RP256` = `RSAPSS-SHA256`).<br>• **معاملات PSS:** `MGF1-SHA256`، `saltLength = 32`. **نص التوقيع واحد حصرًا للصيغتين:** `UTF8("HISN-LIC-V1|" + alg + "|" + kid + "|" + payloadB64)`. محلل واحد ومتحقق واحد مختبران بـ `test-vectors/`! |
| **HISN-A05** | **خوارزميات قديمة أو اعتماديات غير مبررة أو تشفير غير موثّق** (`RSACryptoServiceProvider` PKCS1 فقط؛ AES-CBC بلا HMAC؛ أو اعتماديات خارجية لـ Ed25519 في .NET) | الثلاثة + المراجعة | توحيد **`RSA-PSS-SHA256`** (2048 افتراضيًا / 4096 اختياريًا) بدون اعتماديات خارجية في V1 (مع إلزام استخدام `RSACng` على `net48`)، وحارس منع استبدال الخوارزمية (`Algorithm Confusion Guard`)، وحصر التشفير المتماثل في **`AES-256-GCM`** فقط. **ملاحظة `net48`:** لا يحتوي `AesGcm` ولا `CryptographicOperations.ZeroMemory`، فيُستخدم CNG عبر P/Invoke للأول وتصفير يدوي محمي من تحسين المترجم للثاني. |
| **HISN-A06** | **تلاعب ساعة النظام وحذف ملف الحالة والتزامن متعدد العمليات** (الاعتماد على `UtcNow` فقط؛ قابلية مسح ملف الحالة لإعادة ضبط المدة؛ تعارض AutoCAD متعدد النوافذ) | الثلاثة + المراجعة | **حارس الزمن الرتيب المزدوج (`Dual-Store Monotonic Clock Guard`):**<br>• حفظ `lastSeenUtc` + `activationMarker` محميين بـ DPAPI/HMAC في **موقعين مستقلين** (ملف حالة + Registry/ملف ظل).<br>• **سياسة الحذف/الاسترجاع (Fail-Closed):** بعد أول تفعيل لترخيص مؤقت، اختفاء أحد المخزنين أو تراجع الزمن عن `lastSeenUtc` بأكثر من هامش التسامح (30–60 دقيقة لـ NTP/DST) = `ClockTampered`.<br>• **فك القفل:** كود `HISN-UNLOCK-V1` موقَّع من المدير ومربوط بـ `licenseId` والجهاز و`nonce` من طلب العميل، ويُستخدم مرة واحدة.<br>• **النطاق:** التراخيص الدائمة بلا تاريخ انتهاء مستثناة من الحارس.<br>• **حدود معلنة:** حذف المخزنين معًا أو استرجاع snapshot لا يمكن كشفه أوفلاين بشكل موثوق.<br>• **التزامن:** كتابة ذرية (`temp + atomic replace`) مع `Mutex` مسمّى ومحاولات إعادة محدودة لدعم تعدد جلسات التطبيق/AutoCAD. |
| **HISN-A07** | **أبواب خلفية للاختبار وازدواجية الكود في الإنتاج** (`SetTestState()`, `SetPublicKey()` عامة، 3 مجلدات ترخيص متداخلة) | SmartGully | **مصدر حقيقة واحد (`Single Licensing Module`)**: `sealed` validator بمفتاح عام مدمج وقت البناء فقط (بلا setters عامة)، ومنع أي test backdoors في `ClientProtected`. |
| **HISN-A08** | **افتراضي البناء غير آمن ومخاطر تدوير المفاتيح بالخطأ** (`OwnerUnprotected` كافتراضي؛ زر توليد مفاتيح في الواجهة اليومية؛ غياب خطة تسريب المفتاح) | SmartGully / Smart Plot PDF / المراجعة | **الافتراضي الآمن (`Secure-by-Default`):**<br>• `HisnBuildType` افتراضيه **`ClientProtected`** دائمًا.<br>• `OwnerUnprotected` يتطلب تمريرًا صريحًا + تحذير بناء واضح + **يُرفض افتراضيًا في CI ومهام Release/Publish** إلا بعلم صريح `-AllowOwnerUnprotected`.<br>• خزنة ثابتة (`Fixed Vault`) وفشل بناء فوري عند غياب `PublicKey` أو عدم تطابق `kid`. لا يوجد زر توليد مفاتيح جديد في الواجهة اليومية للـ Manager. |
| **HISN-A09** | **حماية محتوى بدون هرم مفاتيح واضح أو بأسرار نصية مكشوفة** (`AppSecret` نصي داخل العميل + غياب `AAD` وسياسة Nonce) | Atlas + المراجعة | **هرم مفاتيح صريح في `05-content-encryption-profile.md`:**<br>• **المستوى 1 (حزمة أصول موحدة — مثل Atlas):** تشفير per-file بـ `AES-256-GCM` مع nonce عشوائي 96 بت فريد لكل ملف (عدم إعادة استخدام مطلق) و`AAD = UTF8(productId\|schemaVersion\|logicalPath)` لمنع تبديل الملفات، وفك التشفير في الذاكرة فقط (`MemoryStream`) خلف بوابة `ValidateNow()`.<br>• **المستوى 2 (مفتاح مغلّف داخل الترخيص — أصول عالية القيمة):** لفّ `DEK` داخل الترخيص/مفتاح مشتق لكل عميل.<br>• تصريح صريح بحدود الحماية المحلية في `THREAT_MODEL.md`. |
| **HISN-A10** | **غياب سياسة إصدارات العقد ومنع الرجوع للخلف (Downgrade) وإلغاء التراخيص** | المراجعة | تجاهل الحقول غير المعروفة داخل نفس `schemaVersion` للتوافق المستقبلي، ورفض أي `schemaVersion` أعلى/غير معروف (Fail-Closed)، ودعم `minAppVersion` / `maxAppMajorVersion` + قائمة مدمجة `revokedKids` و`revokedLicenseIds` في الإصدارات الأحدث للاستجابة لحوادث التسريب. |
| **HISN-A11** | **تسرب الأسرار أو أدوات المالك في حزمة العميل وغياب Authenticode** | الثلاثة + المراجعة | بوابة **`Test-HisnClientRelease.ps1` + `hisn_audit.py`**: فحص أسماء ومحتوى ملفات العميل ضد أي مفتاح خاص أو أداة إدارة أو سلاسل PEM/XML خاصة **دون طباعة أي سر في المخرجات (Secret Redaction)**، وتوثيق خطوة **Authenticode Code Signing** بشكل منفصل عن توقيع الترخيص، وتوليد `checksums.sha256` و`release_manifest.json` وأمر **ROM0**. |
| **HISN-A12** | **فجوة التوافق بين اللغات وغياب اختبارات سلوك الوكيل** | المراجعة | مجلد **`test-vectors/`** بمتجهات ذهبية موحدة تختبرها C# وPython وNode.js وPowerShell، ومجلد **`evals/`** لاختبار التزام الوكيل باستدعاء المهارة وعدم إعلان "تم" بدون `DoneProof`. |

---

## 3. المعمارية القياسية لنظام حِصْن | HISN v2.1

```mermaid
flowchart LR
    subgraph Vault["خزنة المطور (Owner-Only — لا تُشحن للعميل ولا تدخل Git)"]
        VKey["private_key.hisnvault\n(DPAPI / AES-256-GCM PBKDF2-600k)"]
        VPub["public_key.pem + kid"]
        LM["HISN License Manager\n(GUI + CLI + Audit CSV\nبلا زر توليد مفاتيح يومي)"]
        VKey --> LM
    end

    subgraph Build["خط البناء والإصدار (ClientProtected افتراضيًا + ROM0)"]
        BProp["HisnBuildType:\nClientProtected (Default)\nOwnerUnprotected (Explicit + Blocked in CI)"]
        Inject["حقن PublicKey + kid\nوقت البناء (Fail-Closed)"]
        SecScan["HISN Security Scan\n(Redacted Leak Check + kid Match)"]
        SignExe["Authenticode Code Signing\n(اختياري ومفصول عن الترخيص)"]
        VPub --> Inject --> BProp --> SecScan --> SignExe
    end

    subgraph Client["تطبيق العميل (ClientProtected)"]
        HWID["HISN-HWID-V1\n4 إشارات (anchored_v1 أو strict)\nلا إشارات خام تغادر الجهاز"]
        UI["واجهة التفعيل EN/AR\n(نسخ HWID + استيراد ملف / لصق HISN1)"]
        Verify["HISN Verifier (Fail-Closed)\nRSA-PSS-SHA256 -> VerifiedLicense\n+ ValidateNow() + Dual-Store ClockGuard"]
        Guard["Feature Guard / Content Gate\n(AES-256-GCM + AAD في الذاكرة فقط)"]
        HWID --> UI
        UI --> Verify --> Guard
    end

    HWID -- "1. إرسال رمز/بصمات الجهاز (Hash فقط)" --> LM
    LM -- "2. ملف HISN-LIC-V1 أو كود HISN1.RP256.<kid>.<payload>.<sig>" --> UI
```

### مواصفة الغلاف والكود المضغوط (صيغة واحدة مغلقة)
- **الغلاف الكامل (ملف `.hisnlic` أو امتداد المنتج):**
```json
{
  "format": "HISN-LIC-V1",
  "alg": "RSAPSS-SHA256",
  "kid": "a1b2c3d4e5f60718",
  "payloadB64": "<base64url-utf8-json>",
  "signature": "<base64url-rsapss-sha256-signature>"
}
```
- **الكود المضغوط (للصق السريع في واتساب/الإيميل):**
```text
HISN1.RP256.<kid>.<payloadB64>.<signature>
```
- **المدخل التشفيري الموقّع للصيغتين معًا (بايت ببايت):**
```text
UTF8("HISN-LIC-V1|" + alg + "|" + kid + "|" + payloadB64)
```
- **حقول الـ Payload الموقّعة بالكامل:**
  `schemaVersion` (`1`) · `productId` · `productName` · `publisher` · `licenseId` · `licenseType` (`Perpetual` | `TimeLimited` | `Trial`) · `hwidVersion` (`v1`) · `hwidMatchPolicy` (`anchored_v1` | `strict`) · `hwidHash` · `hwidComponents` (`{ "a", "b", "c", "d" }`) · `issuedAtUtc` · `notBeforeUtc` · `expiresAtUtc` (`null` للدائم) · `minAppVersion` · `maxAppMajorVersion` · `features` · `edition` · `customer` · `notes`.

### قواعد الترميز و`kid`
- كل `base64url` بدون حشو `=`. تُزال المسافات وأسطر البريد من كود اللصق قبل تحليله.
- `kid` = أول 16 خانة hex من `SHA-256(SubjectPublicKeyInfo DER)`.
- المتحقق لا يقبل إلا المفاتيح العامة المدمجة فيه، ولا يقبل `alg` غير المثبّت لذلك المفتاح.

### صيغة طلب التفعيل `HISN-REQ-V1`
```text
HISNREQ1.<payloadB64>.<check>
```
- الحمولة: `productId` · `appVersion` · `hwidVersion` · `hwidComponents` · `nonce` · `createdAtUtc`.
- `check` = أول 8 خانات hex من `SHA-256(payloadB64)`، لكشف أخطاء النسخ فقط وليس للأمان.

### فك قفل الساعة `HISN-UNLOCK-V1`
- كود: `HISNU1.RP256.<kid>.<payloadB64>.<signature>`
- المدخل الموقّع: `UTF8("HISN-UNLOCK-V1|" + alg + "|" + kid + "|" + payloadB64)`
- الحمولة: `licenseId` · `hwidComponents` · `nonce` · `issuedAtUtc`.

---

## 4. العقد التشغيلي للوكيل (بوابة إلزامية + 5 مراحل)

0. **البوابة الإلزامية الدائمة (`Gate 0 — Pre-Protection Security Audit`):**
   تعمل تلقائيًا قبل تنفيذ أي حماية (أوفلاين / هجين / أونلاين) وفق [HISN_PRE_PROTECTION_AUDIT_PLAN_AR_v1.0.md](./HISN_PRE_PROTECTION_AUDIT_PLAN_AR_v1.0.md) لإصدار القرار المزدوج (`protectionGate` + `productRisk` ← `BLOCK / FIX-FIRST / GO`) وجرد سطح الحماية؛ ولا يُركّب ترخيص فوق ثغرة `BLOCK` قبل إصلاحها.
1. **المرحلة 1 — الاستيعاب والتوجيه (`Intake & Unified Track Router`):**
   تحديد المسار والوضع:
   - **`Mode S (Secure & Clean Code Only — بدون ترخيص/تفعيل)`:** فحص الكود (`SEC-01..05` + `APP-01..11` + `CLEAN-01..06`)، توليد توجيهات تنفيذ آمنة تمنع الكود الميت والعشوائي وابتلاع الأخطاء، تنفيذ إصلاح جراحي منضبط، وإعادة الفحص (`Check → Directives → Fix → Verify`) مع تسجيل قواعد الترخيص `HISN-A*` كـ `N/A`.
   - **`Mode A (Offline Protect/Retrofit)`** · **`Mode B (Standalone Audit & Remediate)`** · **`Mode C (Vault & Release Ops)`** · **`Mode D (Content Encryption)`** · **`Mode E (Online / Hybrid — تفعيل بمفتاح أو بالحساب)`**، وتعبئة بطاقة مواصفات المشروع (`HISN Protection Spec`).
2. **المرحلة 2 — خطة حماية قابلة للمراجعة (`Reviewable Plan`):**
   عرض خوارزمية V1 (`RSA-PSS-SHA256`, `saltLength=32`)، سياسة HWID (`anchored_v1` أو `strict`)، خريطة الأوامر المحمية/المفتوحة (في طبقة الخدمة لا زر الواجهة فقط)، موقع الخزنة، حدود `THREAT_MODEL`، وقائمة المخرجات قبل كتابة الكود.
3. **المرحلة 3 — التنفيذ الهندسي المنضبط (`Implementation`):**
   - وحدة ترخيص واحدة (`*.Licensing`) + واجهة تفعيل AR/EN + خط بناء ثنائي النكهة (`ClientProtected` افتراضيًا) مع ROM0 + توثيق المالك والعميل.
   - **قاعدة تسليم إلزامية لكل برنامج أوفلاين (`Mandatory Owner Activation Package`):** يجب على الوكيل دائمًا بناء وتجهيز **حزمة المالك الكاملة للتفعيل** معزولةً عن نسخة العميل داخل `05_License_Manager/` (أو `03_License_Manager/`):
     1. أداة إدارة وإصدار التراخيص (`<Product>.LicenseManager` — CLI في `v1.0` وGUI+CLI في `v1.1` بلا زر توليد مفاتيح يومي).
     2. خزنة المفاتيح المشفّرة بجوارها (`<Product>_LicenseVault\`: `private_key.hisnvault` بـ DPAPI/AES-GCM، و`public_key.pem`، و`key_meta.json` مع `kid`، وسكربت تهيئة الطوارئ والنسخ الاحتياطي/الاستعادة).
     3. الملحقات التشغيلية بجوار الخزنة: `GeneratedLicenses/`، `ActivationMessages/` (رسائل تفعيل AR/EN جاهزة مع كود اللصق `HISN1...`)، `generated_licenses.csv` (سجل الإصدارات)، و`README_DO_NOT_SHARE.txt`.
4. **المرحلة 4 — الاختبارات وبوابات القبول (`DoneProof` — إلزامية):**
   - اختبارات إيجابية كاملة + **14 اختبارًا سلبيًا إلزاميًا** (غياب الملف، تلف JSON، تعديل أي حرف في Payload بما فيه `notes`، تبديل `alg`/`kid`، فراغ المفتاح العام، اختلاف المنتج، اختلاف الجهاز/كسر النصاب، انتهاء الصلاحية، قبل `notBeforeUtc`، إرجاع الساعة، حذف أحد مخزني الساعة، نسخ ملف الترخيص لجهاز آخر، توقيع بملح طوله غير 32، إعادة استخدام كود فك القفل).
   - اجتياز **فحص التسرب الآلي** (`Test-HisnClientRelease` / `hisn_audit.py --release-dir`) مع حجب أي أسرار من السجلات والتأكد من صفر تسرب لحزمة المالك داخل مخرجات العميل.
5. **المرحلة 5 — التسليم (`Handoff`):**
   تقرير أدلة نهائي (بلا أي مفاتيح خاصة أو أسرار مطبوعة) + أمر ROM0 + تذكير النسخ الاحتياطي المشفّر للخزنة.

---

## 5. هيكل مستودع المهارة الكامل (`D:\My Software\Skills\HISN`)

```text
D:\My Software\Skills\HISN\
├── SKILL.md                                    # الدليل التشغيلي المختصر (AR/EN triggers + Do NOT use when + 5-phase protocol)
├── README.md                                   # نظرة عامة وتعليمات التثبيت متعدد الوكلاء
├── THREAT_MODEL.md                             # نموذج التهديد الصادق + خطة الاستجابة لاختراق المفتاح الخاص + سياسة VMs + إمكانية تعديل كود .NET/Python/Electron لتخطي التحقق
├── SECURITY.md                                 # سياسة الأمان والإفصاح وعدم طباعة الأسرار
├── LICENSE                                     # ترخيص المشروع
├── VERSION                                     # رقم الإصدار المصدري (1.0.0)
├── CHANGELOG.md                                # سجل التغييرات
├── HISN_MASTER_PLAN_AR.md                      # هذه الخطة المرجعية (v2.1)
├── .gitignore                                  # حظر أي خزنات أو مفاتيح خاصة أو ملفات بناء
├── .github/
│   └── workflows/
│       └── ci.yml                              # تشغيل الاختبارات + interop + self-verify + فحص القوالب
├── references/
│   ├── 01-cryptography-and-envelope.md         # RSA-PSS-SHA256 (RSACng في net48) + HISN-LIC-V1 + HISN1 compact + v1.1 Ed25519
│   ├── 02-hardware-identity.md                 # HISN-HWID-V1 + تصفية OEM + anchored_v1/strict + الخصوصية + VMs + إعادة الإصدار
│   ├── 03-vault-and-key-lifecycle.md           # HISN-VAULT-V1 + DPAPI/AES-GCM + النسخ الاحتياطي + تدوير/اختراق المفتاح
│   ├── 04-enforcement-and-clock-guard.md       # Fail-Closed + VerifiedLicense/ValidateNow + Dual-Store ClockGuard + التزامن الذري
│   ├── 05-content-encryption-profile.md        # هرم مفاتيح المحتوى + AES-256-GCM + AAD + Nonce + حدود ZeroMemory
│   ├── 06-dual-build-and-release-rom0.md       # ClientProtected افتراضيًا + حظر OwnerUnprotected في CI + Authenticode + ROM0
│   ├── 07-activation-ux-and-i18n.md            # واجهة التفعيل وLicense Manager (AR/EN + RTL)
│   └── 08-audit-checklist-and-anti-patterns.md # القواعد HISN-A01..A12 المربوطة بـ hisn_audit.py
├── schemas/
│   ├── hisn-license-envelope.v1.schema.json
│   ├── hisn-license-payload.v1.schema.json
│   ├── hisn-vault-meta.v1.schema.json
│   └── hisn-audit-report.v1.schema.json
├── test-vectors/                               # متجهات ذهبية: التحقق من التوقيع + تطبيع HWID وتصفية OEM (توقيع PSS عشوائي فلا تُقارن بايتاته)
│   ├── README.md                               # تحذير واضح: مفاتيح اختبار فقط — لا تُستخدم في الإنتاج
│   ├── test_keys_DO_NOT_USE_IN_PROD.json
│   ├── valid_envelopes.v1.json                 # ملفات + أكواد HISN1 مضغوطة (دائم/مؤقت/quorum/strict)
│   ├── hwid_cases.v1.json                      # التطبيع وقيم OEM وحالات تغيير العتاد
│   └── invalid_envelopes.v1.json               # حالات التلاعب والانتهاء وتبديل alg/kid
├── scripts/
│   ├── hisn_crypto_ref.py                      # المرجع التشفيري الكامل: خزنة مشفرة، توقيع/تحقق، توليد test-vectors
│   ├── hisn_audit.py                           # مدقق ساكن (قراءة فقط، للفحوص الآلية الموثوقة؛ الباقي قائمة مراجعة، حجب أسرار، استثناء bin/obj/.venv)
│   ├── hisn_self_verify.py                     # مدقق ذاتي لبنية المهارة والروابط والـ schemas والمتجهات
│   ├── Initialize-HisnVault.ps1                # تهيئة خزنة مشفرة حقيقيًا (DPAPI + نسخة احتياطية AES-256-GCM)
│   ├── Test-HisnClientRelease.ps1              # فحص مخرجات العميل ضد التسرب (مع حجب الأسرار) + تطابق kid
│   └── install.ps1                             # مثبّت متعدد الوكلاء: -Targets gemini,opencode,claude,cursor
├── templates/
│   ├── dotnet-multi/                           # Multi-target (net48 via RSACng; net8.0-windows; net10.0-windows) + ClockGuard + WPF Guard
│   ├── python/                                 # Python 3.10+ (cryptography RSA-PSS + HISN-LIC-V1 + HWID + ClockGuard)
│   ├── node-electron/                          # Node.js / Electron (node:crypto RSA-PSS بدون اعتماديات + HISN-LIC-V1)
│   └── release/                                # MSBuild Dual-Build props (ClientProtected default) + Inno Setup + AR/EN strings
├── tests/
│   ├── test_crypto_and_vectors.py              # اختبارات Python ضد test-vectors (موجبة وسالبة)
│   ├── test_node_interop.mjs                   # اختبارات Node.js ضد نفس test-vectors
│   ├── dotnet_interop/                         # مشروع xUnit/Console على .NET 10 يختبر قالب C# ضد نفس test-vectors
│   ├── test_audit_detector.py                  # محاكاة القواعد HISN-A01..A12 والتأكد من رصدها وحجب الأسرار 100%
│   └── test_skill_governance.py                # فحص SKILL.md والروابط والـ schemas والـ evals
├── evals/
│   └── hisn_agent_evals.json                   # سيناريوهات اختبار سلوك الوكيل (تفعيل المهارة، عدم التفعيل الخاطئ، رفض إنهاء بلا DoneProof)
└── docs/
    └── evidence/
        └── reference_projects_audit_summary.md # توثيق منقّح (بلا أي أسرار) لأدلة العيوب في المشاريع الثلاثة المرجعية
```

---

## 6. مراحل التنفيذ ومعايير القبول (`Execution Phases`)

| الإصدار | نطاق العمل | معيار القبول (`DoneProof`) |
|---|---|---|
| **v1.0 — أ: العقود** | `schemas/` (الترخيص، الطلب، فك القفل، الخزنة)، `THREAT_MODEL.md`، `SECURITY.md`، `.gitignore`، `evals/` أولية | الـ schemas صالحة وتغطي كل حقول المواصفة. |
| **v1.0 — ب: المتجهات** | `hisn_crypto_ref.py` (مرجع اختبار) و`test-vectors/` بما فيها `hwid_cases` | كل متجه موجب يُقبل وكل سالب يُرفض بالسبب المتوقع. |
| **v1.0 — ج: .NET** | قالب `net48;net8.0-windows;net10.0-windows`، أداة إصدار CLI على `net10.0` مع الخزنة، `Test-HisnClientRelease.ps1` | نجاح المتجهات على الأهداف الثلاثة، وتجربة فعلية على AutoCAD المتاح، وصفر أسرار في المخرجات. |
| **v1.0 — د: المهارة** | `SKILL.md`، المراجع اللازمة، `install.ps1`، CI | اجتياز `hisn_self_verify.py` و`evals/` ومراجعة بشرية. |
| **v1.1** | Python وNode/Electron، واجهة License Manager الرسومية، `hisn_audit.py` | توافق متبادل (إصدار بمنصة وتحقق بأخرى)، وتشغيل المدقق على المشاريع الثلاثة. |
| **v1.2** | تشفير المحتوى (يشمل AES-GCM على `net48` عبر CNG) | اختبارات تلاعب وتبديل ملفات وتفرّد nonce. |

---

## 7. القرارات المعتمدة

1. **الخوارزمية:** `RSA-PSS-SHA256` مع `MGF1-SHA256` و`saltLength = 32`.
2. **سياسة العتاد الافتراضية:** `anchored_v1`، مع `strict` كخيار صريح.
3. **النطاق:** التنفيذ على مراحل v1.0 ثم v1.1 ثم v1.2. هيكل المستودع أعلاه هو الشكل النهائي، ولا يُنشأ جزء قبل مرحلته.
