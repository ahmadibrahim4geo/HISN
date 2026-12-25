# خطة فحص أمان المنتج قبل الحماية | HISN Pre-Protection Security Audit Plan (v1.0 — النسخة النهائية بعد المراجعة)
## المنهجية القياسية لاكتشاف الثغرات ومواطن الضعف وخطة الإصلاح قبل تطبيق حِصْن | HISN

> [!IMPORTANT]
> **الهدف الاستراتيجي:** قبل تركيب نظام الترخيص والحماية على أي منتج (جديد أو قائم)، تُنفَّذ هذه الخطة لتقييم **أمان الكود والبيئة والبناء والاعتماديات وجاهزية الحماية**، وكشف الثغرات ومواطن الضعف بوضوح، وإنتاج **خطة إصلاح أولوية بأولوية** مع قرار بوابة مزدوج (`protectionGate` + `productRisk` ← `overallDecision`) يمنع نهائيًا «النتيجة الخضراء الكاذبة» (`False Green`) عندما يكون جزء لم يُفحص.
>
> تتكامل هذه الخطة مباشرةً مع [HISN_MASTER_PLAN_AR.md](./HISN_MASTER_PLAN_AR.md) (`v2.1` — وضع `Mode B`) و[HISN_ONLINE_PLAN_AR_v1.1.md](./HISN_ONLINE_PLAN_AR_v1.1.md) (`HISN Online v1.0`). نطاق `v1.0` يغطي تطبيقات سطح المكتب والإضافات (`.NET` / `Python` / `Node-Electron`)؛ وعند اكتشاف مكوّن ويب/API (`ASP.NET Core` أو SaaS) يُحال تلقائيًا إلى ضوابط `HISN Online (O1..O6)` ومسار SaaS المستقل.

---

## 1. فلسفة الفحص ونطاقه وحدوده الصادقة

ينقسم الفحص المسبق إلى **ثلاث طبقات متكاملة** بمرجع قواعد واحد (`rules/hisn_rules.v1.json`) ومصفوفة منع ازدواجية (`mapsTo`):
1. **طبقة أمان المنتج الأساسي (`Product AppSec Baseline`):** قواعد الأسرار وGit (`SEC-01..05`) + قواعد أمان الكود وسلسلة التوريد (`APP-01..11`).
2. **طبقة نظافة الكود والبرمجة الآمنة (`Secure & Clean Code Hygiene` — `CLEAN-01..06`):** تعمل **حتى عندما لا يطلب المستخدم أي حماية أو ترخيص (`Mode S`)** لضمان عدم كتابة أكواد عشوائية أو ميتة أو مكررة أو ابتلاع أخطاء صامت، وإنتاج توجيهات تنفيذ عملية للوكيل بعد الفحص.
3. **طبقة جاهزية الحماية والترخيص (`Protection & Licensing Readiness`):** قواعد **`HISN-A01..A12`** + جرد سطح الحماية ومسارات الالتفاف (`Bypass Path Audit`). *(تُسجَّل تلقائيًا كـ `N/A — Mode S` عندما يطلب المستخدم فحصًا وبرمجة آمنة فقط دون تفعيل أو ترخيص.)*

### حدود الأدوات بصدق (`Static vs. Manual vs. Runtime`)
| نوع الفحص | ما يكشفه بموثوقية عالية | ما لا يكشفه وحده (يتطلب طبقة أخرى) |
|---|---|---|
| **فحص ساكن آلي (`hisn_audit.py`)** | الأسرار والمفاتيح الصريحة والمرمّزة بـ Base64/Hex متعدد الطبقات، `.gitignore`، تعطيل TLS، `BinaryFormatter`/XOR الثابت، `RSACryptoServiceProvider`، `SetTestState`/`SetPublicKey`، افتراضي `OwnerUnprotected`، مسح نصوص/موارد الثنائيات في `--release-dir` | ثغرات منطق الأعمال (`Business Logic`)، تجاوز بوابة حماية عبر مسار غير متوقع، أخطاء التزامن الحقيقية |
| **مراجعة كود موجَّهة (يدوية/وكيل)** | مسارات تجاوز الحماية (`Guard Bypass`)، الفشل المفتوح (`Fail-Open`)، إغفال التحقق عند الإقلاع، فجوات صلاحيات الأوامر والاختصارات | سلوك التجميع الفعلي واختبارات `net48`/`net10` |
| **فحص الاعتماديات (`SCA`: سلبي افتراضيًا / نشط بموافقة) + التشغيل** | ثغرات الحزم (`OSV` أو أدوات الحزم في بيئة معزولة)، الاختبارات السلبية الـ 14، فحص مخرجات النشر الفعلية (`Test-HisnClientRelease.ps1`) | تحليل `*.csproj` وحده لا يرى الاعتماديات غير المباشرة (`transitive`)؛ يتطلب `packages.lock.json` أو `*.deps.json` |

---

## 2. قواعد السلامة الصارمة وحماية سجل التدقيق (غير قابلة للتفاوض)

1. **قراءة فقط بالكامل (`100% Read-Only`) وكتابة التقرير خارج الهدف:**
   - لا يُعدِّل الفاحص أي ملف في المشروع المستهدف، و**تُكتب التقارير إجباريًا في `-OutDir` خارج مجلد المشروع** حتى لا نخرق قاعدة القراءة فقط ولا يُضاف التقرير لـ Git الخاص بالمشروع (لأنه يحتوي خريطة داخلية حساسة للمسارات والأوامر).
   - **لا يُشغَّل أي كود من المشروع المستهدف في الوضع الافتراضي** (الوضع السلبي لا يستدعي `MSBuild`/`restore` ولا يفتح أي اتصال شبكة).
2. **حجب الأسرار ومنع «أوراكل القاموس» (`Anti-Oracle Secret Redaction`):**
   - عند اكتشاف أي سر، **يُحظر تمامًا طباعة قيمته الخام** في الطرفية أو JSON أو Markdown أو SARIF.
   - **لا يُستخدم `SHA-256` غير مملّح** كبصمة للأسرار (لمنع هجوم القاموس ضد التقرير):
     - للأسرار عالية الإنتروبيا (مفاتيح خاصة/Tokens): بصمة **`HMAC-SHA256` بمفتاح عشوائي مؤقت يُولَّد لكل فحص ولا يُحفظ** (لتجميع التكرار داخل نفس التقرير فقط).
     - للأسرار منخفضة الإنتروبيا (كلمات مرور/PIN/سلاسل قصيرة): **بلا بصمة نهائيًا** — يُطبع فقط `REDACTED (type=<kind>, length=<n>)`.
3. **ضوابط أمان أداة الفحص واستثناءات المسارات (`--release-dir` يتقدم على الاستثناءات):**
   - حدود صارمة: أقصى حجم للملف النصي (2 MB)، أقصى حجم للثنائي في مسح النشر (50 MB)، مهلة زمنية للملف والفحص، **عدم تتبّع `symlinks`/`junctions` خارج الهدف**، ودعم `UTF-8 / UTF-16 / BOM / Windows-1256`.
   - استثناء مجلدات البناء (`bin/`, `obj/`, `.git/`, `.venv/`, `venv/`, `node_modules/`, `packages/`, `TestResults/`) من فحص الكود المصدري.
   - **قاعدة `--release-dir` الحاسمة (لأن مخرجات .NET قد تقع داخل `bin/Release/.../publish` وإضافات AutoCAD في `bin/Release`):** يتقدم المسار الممرَّر في `--release-dir <path>` على كل الاستثناءات وتُطبَّق عليه قواعد فحص النشر والثنائيات (`SEC-05`, `APP-11`). **وإذا لم يُحدَّد `--release-dir` فتُسجَّل `SEC-05` بحالة `NOT_ASSESSED` (ولا تُحسب أبدًا `PASS`!).**
4. **استثناءات منضبطة (`.hisnauditignore`) وأثرها على القرار:**
   - كل كتم يتطلب `ruleId` + `path` + `reason` + `expiresOn`.
   - **حظر كتم `Critical` أو `High`** إلا بعلم صريح `-AllowHighSuppression`.
   - **أثر الكتم على `overallDecision`:** الكتم الصالح وغير المنتهي والمصرح به ينقل النتيجة إلى `suppressions[]` ولا يدخل في حساب القرار؛ أما **الكتم المنتهي الصلاحية أو غير المصرح به** فيُعامل كنتيجة نشطة كاملة وتدخل فورًا في القرار وكود الخروج!
5. **تنظيف تاريخ Git وتدوير الأسرار المسربة:**
   - `--git-history` يعمل بحد أقصى (مثل آخر 500 commit).
   - حذف ملف سر من النسخة الحالية **لا يكفي أبدًا**؛ إذا دخل تاريخ Git يلزم: (1) **تدوير وإلغاء السر فورًا**، (2) تنظيف التاريخ بـ `git filter-repo` أو `BFG` + `force-push` + إبطال forks/caches، (3) تفعيل الوقاية (`pre-commit` + `GitHub Push Protection`).
   - **حقيقة صادقة:** أي سر شُحن داخل نسخ عملاء منشورة لا يُبطَل فعليًا إلا بإصدار تحديث للعميل يُبطل القديم (`THREAT_MODEL.md`).

---

## 3. مسار الفحص المسبق (6 مراحل قياسية للوكيل)

```mermaid
flowchart TD
    S0["المرحلة 0: الاستطلاع + الاستبيان التشغيلي للمالك\n(اللغة، نقاط الدخول، نموذج التهديد، حوكمة الخزنة)"]
    S1["المرحلة 1: فحص الأسرار والخزنة وGit ومخرجات --release-dir\n(SEC-01 .. SEC-05)"]
    S2["المرحلة 2: أمان الكود والاعتماديات والتحديث\n(APP-01 .. APP-11 | SCA سلبي/نشط أو NOT_ASSESSED)"]
    S3["المرحلة 3: فحص الحماية القائمة وجاهزية HISN\n(HISN-A01 .. HISN-A12 | مع منع الازدواجية)"]
    S4["المرحلة 4: جرد سطح الحماية ومسارات الالتفاف\n(أوامر محمية في طبقة الخدمة vs مفتوحة دائمًا)"]
    S5["المرحلة 5: القرار المزدوج المرتبط بـ CI Exit Codes\n(protectionGate + productRisk -> BLOCK / FIX-FIRST / GO)"]

    S0 --> S1 --> S2 --> S3 --> S4 --> S5
```

### المرحلة 0 — الاستطلاع وخريطة السطح + الاستبيان التشغيلي للمالك (`Reconnaissance`)
1. **الاستطلاع الآلي من الملفات:** تحديد اللغات والأطر (`.NET 10/8/net48`, WPF/WinForms/AutoCAD Plugin/Python/Node-Electron)، خريطة المشاريع، نقاط الدخول (`[CommandMethod]`، Ribbon/Menus/Shortcuts، CLI، مستوردات الملفات)، وهل المشروع `Greenfield` أم `Retrofit`؟ *(وعند اكتشاف `ASP.NET Core`/ويب يُحوَّل إلى مسار `HISN Online`/SaaS).*
2. **الاستبيان التشغيلي البشري للمالك (8 أسئلة إلزامية):**
   - من يحمل الخزنة والمفتاح الخاص؟ وهل له صلاحية حصرية؟
   - هل توجد نسخة احتياطية مشفّرة للخزنة خارج الجهاز، وهل اختُبرت استعادتها فعليًا؟
   - من يحق له إصدار التراخيص أو فك قفل الساعة؟ وكيف يُسجَّل ذلك؟
   - ما قناة التوزيع والتحديث للعملاء (مثبّت، Portable، Auto-Updater، متجر)؟
   - هل توجد شهادة `Authenticode` لتوقيع المثبّت والملفات التنفيذية؟
   - هل يجمع البرنامج أي بيانات شخصية (`PII`) أو تليمتري أو يرسل تقارير أعطال؟
   - ما نموذج التهديد المقبول مقارنةً بـ [THREAT_MODEL.md](./THREAT_MODEL.md)؟
   - هل سبق رفع المستودع على Git/سحابة عامة أو مشاركته مع طرف خارجي؟

### المرحلة 1 — فحص الأسرار والمفاتيح وتاريخ Git ومخرجات النشر (`SEC-01 .. SEC-05`)
| القاعدة | ما تكشفه | الشدة | `mapsTo` | طريقة الإصلاح القياسية |
|---|---|---|---|---|
| **SEC-01** | مفتاح خاص (`PRIVATE KEY`, `<RSAKeyValue><D>`, `private_key.pem/xml/enc`) داخل `src/` أو المستودع أو Git | `Critical` | `HISN-A01` | نقل المفتاح لخزنة مشفرة خارج المستودع (`HISN-VAULT-V1`) + `.gitignore` + **تدوير المفتاح** إن دخل Git أو نُشر. |
| **SEC-02** | «تشفير وهمي» للمفتاح الخاص أو حالة الترخيص: **فك طبقات Base64/Hex المتداخلة (حتى عمق 3)** لاكتشاف XML/PEM صريح داخل `.enc`، أو XOR بمفتاح ثابت | `Critical` | `HISN-A01` / `HISN-A02` | تشفير حقيقي بـ DPAPI أو `AES-256-GCM + PBKDF2-SHA256 ≥ 600k` بترويسة `HISN-VAULT-V1`. |
| **SEC-03** | **أسرار صلبة في الكود بمعيار شدة صريح:**<br>• **`Critical`:** مفتاح توقيع/شهادة `.pfx` بكلمة سر صريحة، سر قاعدة بيانات/سحابة/بوابة دفع إنتاجية، أو سر حي داخل حزمة عميل.<br>• **`High`:** سر تطبيق داخلي/محتوى محلي (مثل `AppSecret` نصي)، أو سر بيئة تطوير/اختبار داخل سكربتات بناء خارج حزمة العميل. | `Critical` أو `High` (حسب المعيار أعلاه) | `HISN-A09` | إزالة السر من الكود، استبداله بـ Secret Manager / هرم مفاتيح موثّق (`05-content-encryption-profile.md`) وتدويره. |
| **SEC-04** | غياب `.gitignore` أو عدم حظره للملفات الحساسة — **مع الحفاظ على المفتاح العام والأصول المشفرة الشرعية:**<br>يحظر `*_LicenseVault/`, `*.hisnvault`, `private_key*`, `*.key`, `*.pem`, `*.pfx`, `.env`, `HISN_AUDIT_REPORT*` **مع الاستثناء الإلزامي `!public_key.pem` و`!**/public_key.pem`**، وعدم حظر `*.enc` عموميًا إذا كانت أصول المحتوى الشرعية (مثل `data_secure/files/*.enc`) تستخدمه (يُحظر `private_key.enc` تحديدًا). | `High` | `HISN-A01` | إضافة قواعد `.gitignore` المنضبطة أعلاه قبل إنشاء أي خزنة. |
| **SEC-05** | وجود أدوات المالك أو مفاتيح خاصة داخل `--release-dir` — **شاملًا فحص `EmbeddedResource` ومسح strings للثنائيات (DLL/EXE) بحد 50 MB**. *(إذا لم يُمرَّر `--release-dir` تُسجَّل `NOT_ASSESSED` لا `PASS`!)* | `Critical` | `HISN-A11` | عزل مخرجات البناء تمامًا وتشغيل `Test-HisnClientRelease.ps1` على `--release-dir` قبل كل إصدار. |

### المرحلة 2 — فحص أمان الكود والاعتماديات والتحديث (`APP-01 .. APP-11`)
| القاعدة | ما تكشفه | الشدة | `mapsTo` | طريقة الإصلاح القياسية |
|---|---|---|---|---|
| **APP-01** | **ثغرات الاعتماديات (`SCA` بوضعين صريحين + `osvSnapshotDateUtc`):**<br>• **سلبي (افتراضي — بلا تنفيذ وبلا شبكة):** تحليل `packages.lock.json` / `*.deps.json` / `requirements*.txt` / `package-lock.json` مقابل لقطة OSV محلية مسجَّل تاريخها. *(تنبيه صريح: تحليل `*.csproj` وحده لا يرى الاعتماديات غير المباشرة `transitive` وتُسجَّل التغطية كجزئية!)*<br>• **نشط (اختياري بموافقة في بيئة معزولة فقط):** `dotnet list package --vulnerable` / `pip-audit` / `npm audit` مع تسجيل `scaMode: "active"`.<br>• **إن لم يُشغَّل SCA:** تُسجَّل القاعدة `NOT_ASSESSED`. | `Critical / High` | — | ترقية الحزم المصابة لأقرب إصدار آمن، وتفعيل `RestorePackagesWithLockFile` وإعادة تشغيل الاختبارات. |
| **APP-02** | إلغاء تسلسل خطير (`BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `TypeNameHandling.All/Auto`, Python `pickle.loads`/`yaml.load` غير الآمن) | `Critical` | — | الاستبدال بـ `System.Text.Json` أو `json.loads` / `yaml.safe_load` بأنواع مغلقة وصريحة. |
| **APP-03** | **Path Traversal / Zip Slip** و**XXE** (`XmlDocument`/`XmlReader` دون `DtdProcessing.Prohibit` و`XmlResolver = null`) | `High` | — | احتواء المسار مع الفاصل النهائي لمنع هجوم البادئة (`C:\base-evil`):<br>`Path.GetFullPath(p).StartsWith(Path.GetFullPath(baseDir).TrimEnd(sep) + sep, StringComparison.OrdinalIgnoreCase)` (أو `Path.GetRelativePath` لا يبدأ بـ `..` وليس rooted) + تعطيل DTD/XmlResolver. |
| **APP-04** | حقن أوامر أو قواعد بيانات (`Process.Start` بسلسلة غير مفحوصة / `shell=True` / دمج نصي في SQL) | `Critical / High` | — | استخدام `ArgumentList` / `subprocess.run([...], shell=False)` واستعلامات SQL المُعلَّمة فقط. |
| **APP-05** | تعطيل التحقق من شهادات TLS (`ServerCertificateCustomValidationCallback => true`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) أو غياب إعداد TLS آمن في `net48` | `High` | — | حذف أي تجاوز للشهادات نهائيًا، وفي `net48` استخدام **`SecurityProtocolType.SystemDefault`** (.NET 4.7+) أو `Tls12 \| Tls13` وفرض HTTPS. |
| **APP-06** | تشفير ضعيف (`MD5`/`SHA1` أمنيًا، `DES`/`3DES`، `AES-ECB`، `AES-CBC` بلا HMAC، `System.Random` للرموز، مقارنة `==` غير ثابتة الزمن، XOR ثابت) | `High` | `HISN-A05` | الترقية إلى `SHA-256` و`AES-256-GCM` و`RandomNumberGenerator`/`secrets` و`FixedTimeEquals`. |
| **APP-07** | تسريب بيانات حساسة في `crash_log.txt` أو السجلات أو فك تشفير ملفات محمية داخل `%TEMP%` على القرص | `Medium / High` | `HISN-A09` | تنقية السجلات من PII والأسرار، وفك التشفير في الذاكرة فقط (`MemoryStream`). |
| **APP-08** | الكتابة في `Program Files`، أو تشغيل التطبيق بصلاحية Admin بلا داعٍ، أو `Assembly.Location` في Single-File | `Medium` | — | التخزين في `%LocalAppData%\<Vendor>\<Product>`، و`AppContext.BaseDirectory`، و`asInvoker`. |
| **APP-09** | **قناة التحديث التلقائي / التنزيل غير الموثَّقة:** تحديث عبر HTTP أو تنزيل وتشغيل حزمة دون تحقق توقيع رقمي (`Authenticode` أو `RSA-PSS`) | `Critical` | — | فرض HTTPS + التحقق التشفيري من توقيع الحزمة قبل تشغيل أي تحديث (تحديث غير موقَّع = RCE فوري). |
| **APP-10** | **ثغرات Electron:** `nodeIntegration: true`، `contextIsolation: false`، `webSecurity: false`، غياب `CSP`، أو `shell.openExternal` بمدخلات غير موثوقة | `Critical / High` | — | فرض `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, CSP صارمة، والتحقق من `https:` قبل `openExternal`. |
| **APP-11** | **نظافة سلسلة التوريد ومخرجات `--release-dir`:** `NuGet.config` بمصادر غير موثوقة/HTTP، غياب lock files، شحن `*.pdb`/`*.xml` داخلية أو `appsettings.Development.json` للعميل | `Medium / High` | `HISN-A11` | تقييد مصادر الحزم لـ HTTPS موثوقة + lock files + تنظيف مخرجات العميل من الملفات التشخيصية غير المقصودة. |

### المرحلة 2.5 — وضع البرمجة الآمنة ونظافة الكود بدون ترخيص (`Mode S` — `CLEAN-01..06`)
يمكن تفعيل هذا الوضع **مستقلًا تمامًا دون إضافة أي نظام ترخيص أو تفعيل**، كما يعمل تلقائيًا كطبقة ضبط جودة وتوجيه تنفيذ داخل كل الأوضاع الأخرى:

| القاعدة | ما تكشفه وتمنعه | الشدة | توجيه التنفيذ الإلزامي للوكيل |
|---|---|---|---|
| **CLEAN-01** | **الكود الميت وغير المستخدم (`Dead & Unreachable Code`):** دوال/فئات/ملفات/متغيرات/استيرادات بلا مستدعٍ، أو كتل كود قديمة معلّقة (`commented-out blocks`) | `Medium` | حذف الكود الميت وتنظيف الاستيرادات وعدم إنشاء أي دالة أو ملف بلا مستدعٍ فعلي ومبرر. |
| **CLEAN-02** | **الازدواجية وتعدد مصادر الحقيقة (`Duplicate / Shadow Modules`):** وجود نسختين أو أكثر من نفس الخدمة أو المنطق في مسارين مختلفين | `High` | توحيد التنفيذ في مصدر حقيقة واحد وحذف النسخ الظلية المتضاربة. |
| **CLEAN-03** | **ابتلاع الأخطاء الصامت (`Silent Swallowed Exceptions`):** كتل `catch { }` أو `except: pass` فارغة تخفي أعطال الأمان أو التحقق أو I/O وتنتج سلوكًا عشوائيًا | `High` | معالجة صريحة (Fail-Closed في المسارات الحساسة) أو تسجيل تشخيصي منقّى مع إعادة رمي/إرجاع نتيجة واضحة. |
| **CLEAN-04** | **الأكواد العشوائية وبقايا التجارب (`Scratch & Debug Leftovers`):** دوال/أعلام تجاوز اختبار في الإنتاج، طباعة تشخيصية عشوائية (`Console.WriteLine`/`print`)، أو ملفات مؤقتة منسية داخل `src/` | `High / Medium` | إزالة كل بقايا التجارب قبل التسليم وحصر أدوات الاختبار داخل مشاريع `tests/` فقط. |
| **CLEAN-05** | **حراسة الموارد والمهل (`Resource & Timeout Hygiene`):** كائنات `IDisposable`/ملفات/استعلامات WMI أو شبكة بلا `using`/`with` أو بلا مهلة (`Timeout`) أو كتابة غير ذرية للملفات الحساسة | `Medium` | إلزام `using`/`with` ومهل زمنية صريحة وكتابة ذرية (`temp + replace`) وإغلاق نظيف للموارد. |
| **CLEAN-06** | **التعقيد الوهمي والاعتماديات غير المستخدمة (`Speculative Abstractions & Unused Packages`):** حزم NuGet/pip/npm غير مستخدمة أو واجهات/طبقات وهمية بلا حاجة حقيقية | `Low / Medium` | إزالة الحزم غير المستخدمة والالتزام بالتعديل الجراحي المحدود (`minimal diff`) وعدم اختراع طبقات بلا داعٍ. |

#### حلقة التنفيذ الموجَّهة في `Mode S` (`Check → Directives → Fix → Verify`)
عندما يعمل الوكيل في وضع البرمجة الآمنة (بدون ترخيص):
1. **الفحص (`Check`):** تشغيل `SEC-01..05` + `APP-01..11` + `CLEAN-01..06` (وتسجيل `HISN-A*` كـ `N/A`).
2. **توليد توجيهات التنفيذ (`Execution Directives`):** لكل ثغرة أو كود ميت/عشوائي، يُنتج الوكيل بطاقة توجيه محددة: *(الملف والرمز ← الخطر/الهدر ← نمط الإصلاح الآمن المحدد ← ما يُمنع فعله حتى لا تظهر أكواد عشوائية جديدة ← التحقق المطلوب)*.
3. **الإصلاح الجراحي المنضبط (`Surgical Fix`):** تعديل محصور بمواضع العيوب فقط دون إعادة كتابة عشوائية لملفات سليمة، مع التحقق من عدم ترك أي كود ميت أو متغيرات/استيرادات زائدة.
4. **إعادة الفحص والإثبات (`Re-Check & DoneProof`):** تشغيل الفحص مرة ثانية + البناء والاختبارات (`dotnet build/test` أو `pytest` أو `npm test`) وإثبات صفر تحذيرات/أخطاء حرجة وصفر كود ميت متبقٍ.

---

### المرحلة 3 — فحص الحماية القائمة وجاهزية `HISN` (`HISN-A01 .. HISN-A12`)
- **في `Retrofit`:** فحص الحماية الموجودة مقابل `HISN-A01..A11` مع **إزالة الازدواجية** عبر `mapsTo`.
- **في `Greenfield`:** عرض `HISN-A01..A11` كـ **قائمة متطلبات (`REQUIREMENT`)** لا كـ findings فاشلة.
- **`HISN-A12` للمشاريع الخارجية:** معيار جاهزية (`PASS` / `FAIL` / `N/A`): *«هل تجتاز وحدة الترخيص في المشروع المستهدف متجهات HISN الذهبية والاختبارات السلبية الـ 14؟»*.

### المرحلة 4 — جرد سطح الحماية ومسارات الالتفاف (`Protection Surface & Bypass Audit`)
- **أوامر محمية (`Protected`):** العمليات التجارية الأساسية — توضع البوابة في **طبقة الخدمة/المحرك (`Core / Application Service`)** وليس على زر الواجهة فقط لمنع الالتفاف عبر الاختصارات أو `[CommandMethod]` أو CLI.
- **أوامر مفتوحة دائمًا (`Always-Allowed`):** التشغيل، نسخ كود الطلب `HISN-REQ-V1`، استيراد/لصق الترخيص، المساعدة وحول البرنامج، تبديل اللغة، و**فتح/تصدير ملفات العميل الخاصة**.

### المرحلة 5 — القرار المزدوج وجدول التحويل الصريح وربط CI (`Dual-Axis Gate & Exit Codes`)

#### قاعدة الثقة (`Confidence Rule`)
- نتيجة `Critical` بـ **`confidence: "high"`** (آلية حتمية أو مؤكدة بشريًا) ← تُنتج **`BLOCK`**.
- نتيجة `Critical` بـ **`confidence: "low"` / `"heuristic"`** ← **لا تُنتج `BLOCK` تلقائيًا**؛ تُرفع إلى **`FIX-FIRST`** (تتطلب مراجعة بشرية لتأكيدها كـ `BLOCK` أو استبعادها).

#### جدول التحويل الصريح لحساب `overallDecision`
1. **`protectionGate` (من `SEC-*` + `HISN-A*` + `manualReviewChecklist`):**
   - **`BLOCK`:** أي `Critical` بـ `confidence: high` في `SEC`/`HISN-A`.
   - **`FIX-FIRST`:** أي `High` أو `Critical(low-confidence)` أو `SEC-05 = NOT_ASSESSED` أو أي بند **`PENDING`** في `manualReviewChecklist`.
   - **`GO`:** صفر `Critical`/`High`، وصفر `NOT_ASSESSED`، وصفر `PENDING`، وجدول سطح حماية معتمد.
2. **`productRisk` (من `APP-*` + `SCA`) وجدول تحويله لمستوى البوابة:**

| قيمة `productRisk` | التحويل لمستوى البوابة (`mappedRiskGate`) | الملاحظة |
|---|---|---|
| `Critical` (ثقة عالية) | **`BLOCK`** | يمنع الدمج والنشر قبل الإصلاح |
| `High` أو `Critical (low-confidence)` أو **`NOT_ASSESSED`** | **`FIX-FIRST`** | **ممنوع `GO` عند وجود `NOT_ASSESSED`!** *(يُستثنى فقط بوضع `--scope protection-only` المسجَّل صراحةً في التقرير)* |
| `Medium` | **`GO`** (مع وسم `FIX-BEFORE-RELEASE`) | لا يوقف بدء دمج HISN، لكن يُصلح قبل الشحن التجاري |
| `Low` / `None` | **`GO`** | جاهز |

3. **معادلة القرار النهائي (`overallDecision`):**
   $$\text{overallDecision} = \max(\text{protectionGate},\; \text{mappedRiskGate})$$
   حيث الترتيب الصارم: **`BLOCK` > `FIX-FIRST` > `GO`**.

4. **ربط أكواد خروج CI بـ `overallDecision` مباشرة (لمنع تمرير `BLOCK`/`FIX-FIRST`/`PENDING`):**
   - `Exit 0`: فقط عندما `overallDecision == "GO"` *(أو `FIX-FIRST` حصريًا عند تمرير `--allow-fix-first` في فروع التطوير غير الإنتاجية)*.
   - `Exit 1`: عندما `overallDecision == "BLOCK"` أو `FIX-FIRST` (بما فيها وجود بنود `PENDING` أو `NOT_ASSESSED` أو كتم منتهي الصلاحية).
   - `Exit 2`: خطأ إعداد أو تشغيل للأداة نفسها.

---

## 4. مصدر حقيقة واحد للقواعد وعقد التقرير (`rules/hisn_rules.v1.json`)

- **كتالوج القواعد الموحّد (`rules/hisn_rules.v1.json`):** يستهلكه `hisn_audit.py` و`references/08` و`tests/test_audit_detector.py` دون أي تكرار متعارض.
- **حقول التقرير القياسي (`hisn-audit-report.v1.json`):**
  - `schemaVersion`, `toolVersion`, `rulesetVersion`, `auditedAtUtc`, `scope` (`full` | `protection-only` | `secure-code-only`), `scaMode` (`passive` | `active` | `not_run`), `osvSnapshotDateUtc`, `releaseDir`, `targetFingerprint` (`gitCommit`, `isDirty`, `rootHash`), `projectMode` (`greenfield` | `retrofit`).
  - `coverage` (`filesScanned`, `filesSkipped`, `bytesScanned`, `skipReasons`, `durationMs`), `rulesNotApplicable[]`, `rulesNotAssessed[]`, `suppressions[]`, `limitations[]`.
  - `protectionGate`, `productRisk`, `codeHygieneStatus` (`CLEAN` | `NEEDS_CLEANUP` | `NOT_ASSESSED`), `overallDecision`, `summary` (إحصاء جذور الأسباب بعد إزالة تكرار `mapsTo`).
  - `findings[]`: كل نتيجة تحمل **`findingId` ثابتًا** مشتقًا من `SHA-256(ruleId + "|" + normalizedRelativePath + "|" + semanticAnchor)` حيث `semanticAnchor` هو اسم الدالة/الفئة/المفتاح **وليس رقم السطر ولا قيمة السر أبدًا**، مع حقل `executionDirective` يوجّه الوكيل خطوة بخطوة عند الإصلاح!
  - `ownerQuestionnaire[]`, `manualReviewChecklist[]`, `protectionSurface`.
- **واجهة CLI لأداة `hisn_audit.py`:**
  - `--target <dir>` · `--out-dir <outside-dir>` (إجباري خارج الهدف) · `--release-dir <dir>` (يتقدم على استثناء `bin/`)
  - `--format json,md,sarif` · `--sca-mode passive|active` · `--git-history --max-commits 500`
  - `--baseline <prev-report.json>` (يعرض ما أُصلح وما استُجدّ باستخدام `findingId` الثابت)
  - `--allow-fix-first` (لفروع التطوير فقط؛ الافتراضي الصارم لا يمرر إلا `GO`).

---

## 5. إثبات عملي متسق بأدلة دقيقة على المشاريع المرجعية الثلاثة (منقّح — صفر أسرار)

*(ملاحظة منهجية: الفحص الأولي شمل ملفات الحماية والبناء والترخيص فقط ولم يُجرَ فحص `SCA` أو مسح كامل لكود التطبيق بعد؛ لذا يُسجَّل `SCA: NOT_ASSESSED` بصدق في كل صف إلى جانب القواعد المؤكدة فعليًا في الكود الذي قُرئ.)*

| المشروع المرجعي | الأدلة المرصودة فعليًا (الملف والسطر) | قواعد الحماية (`SEC` + `HISN-A`) | قواعد أمان المنتج (`APP` + `SCA`) | القرار المزدوج المتسق |
|---|---|---|---|---|
| **SmartGully** | • `src/SmartGully.LicenseManager/SmartGully_LicenseVault/private_key.xml`<br>• `src/SmartGully.App/Services/MachineId.cs:29,57` (`VolumeLabel`, `OSVersion`)<br>• `src/SmartGully.App/Services/LicenseService.cs:145,163` (`CheckAndWarn`, `SetTestState`)<br>• `src/SmartGully.App/Services/LicenseValidator.cs:17` (`SetPublicKey`)<br>• `src/SmartGully.LicenseManager/Services/KeyManager.cs:156` (`Aes.Create` CBC بلا HMAC) | `SEC-01` (↔ `HISN-A01`) · `HISN-A07` · `HISN-A03` · `HISN-A06` · `HISN-A08` | `APP-06` (`High`: AES-CBC بلا HMAC) + `SCA: NOT_ASSESSED` | `protectionGate: BLOCK`<br>`productRisk: High` *(+ SCA لم يُفحص)*<br>← **`overallDecision: BLOCK`** |
| **Atlas (أطلس الخرائط)** | • `AtlasApp/src/Atlas.Core/Services/LicenseManager.cs:95-99,204-216,248,274-287` (`Fail-Open`، `Load()` بلا إعادة تحقق، XOR ثابت 8 بايت، `UserName` في HWID)<br>• `AtlasApp/src/Atlas.Core/Services/ContentCrypto.cs:12-18` (`AppSecret` نصي بلا `AAD`)<br>• `AtlasApp/src/Atlas.OwnerTool/App.xaml.cs:36` (`private_key.pem` نصي) | `HISN-A02` · `SEC-01`/`SEC-02` (↔ `HISN-A01`) · `SEC-03` (↔ `HISN-A09`) · `HISN-A03` | `APP-06` (`High`: تشفير XOR ثابت 8 بايت لـ `license.dat`) + `SCA: NOT_ASSESSED` | `protectionGate: BLOCK`<br>`productRisk: High` *(+ SCA لم يُفحص)*<br>← **`overallDecision: BLOCK`** |
| **Smart Plot PDF** | • `tools/Initialize-LicenseVault.ps1:26` و`src/SmartPlotPDF.LicenseManager/LicenseVaultService.cs:46` (`private_key.enc` = Base64 لنص XML)<br>• `src/SmartPlotPDF.Core/Services/MachineCodeService.cs:11` (`MachineName+Domain`)<br>• `src/SmartPlotPDF.Core/Services/LicenseFileService.cs:81,231,291` (`RSACryptoServiceProvider`، `AppendLine`، `IndexOf`)<br>• `tools/Build-Installer.ps1:9` (`OwnerUnprotected` افتراضيًا) | `SEC-02` (↔ `HISN-A01`) · `HISN-A03` · `HISN-A04` · `HISN-A05` · `HISN-A08` | `APP-11` (`Medium`: شحن ملفات `.pdb` في مخرجات الإصدار) + `SCA: NOT_ASSESSED` | `protectionGate: BLOCK`<br>`productRisk: NOT_ASSESSED` *(مع `APP-11: Medium`)*<br>← **`overallDecision: BLOCK`** |

---

## 6. مراحل البناء المتسقة مع الخطة الأساسية v2.1 (`Audit Phases`)

لتجنّب تضخم `v1.0` والمحافظة على التزام الخطة الأساسية v2.1:

| المرحلة | الارتباط بالخطة الأساسية | ما يُبنى | معيار القبول (`DoneProof`) |
|---|---|---|---|
| **A1 — العقود والكتالوج** | ضمن **`v1.0 — أ`** | `schemas/hisn-audit-report.v1.schema.json` (بكل حقول التقرير المزدوج و`NOT_ASSESSED` و`findingId`) + `rules/hisn_rules.v1.json` + `references/08-audit-checklist-and-anti-patterns.md` + `docs/evidence/reference_projects_audit_summary.md` | صلاحية الـ Schema + اتساق `mapsTo` وصفر أسرار في الأدلة. |
| **A2-lite — نواة فحص الأسرار والتسرب** | ضمن **`v1.0 — د`** | `scripts/hisn_audit.py` بنطاق مركّز ومضبوط: **`SEC-01..05` + `--release-dir` + فك Base64 المتداخل + قائمة المراجعة اليدوية + حجب الأسرار المضاد للأوراكل + اختبار Canary** (يُخرج تقارير خارج الهدف) | رصد 100% من fixtures، صفر تسرب Canary، و`SEC-05 = NOT_ASSESSED` عند غياب `--release-dir`. |
| **A2-full — المدقق الكامل (`APP` + `HISN-A` + `SCA` + `SARIF`)** | ضمن **`v1.1`** | استكمال قواعد `HISN-A01..A11` + `APP-02..11` + `--baseline` + `APP-01` (`SCA` سلبي بـ OSV snapshot + نشط معزول اختياري) + تصدير `SARIF 2.1.0` + تشغيل قراءة فقط على المشاريع الثلاثة | رصد كامل للعيوب في المشاريع الثلاثة، `productRisk` متسق، وتصدير SARIF صالح لـ CI. |

---

## 7. التكامل الثلاثي النهائي لحِصْن | HISN

1. **[HISN_PRE_PROTECTION_AUDIT_PLAN_AR_v1.0.md](./HISN_PRE_PROTECTION_AUDIT_PLAN_AR_v1.0.md) (`v1.0`):** فحص المنتج مسبقًا (`Mode B`) وإصدار القرار المزدوج وخطة الإصلاح دون «نتائج خضراء كاذبة».
2. **[HISN_MASTER_PLAN_AR.md](./HISN_MASTER_PLAN_AR.md) (`v2.1`):** تطبيق الحماية الأوفلاين القياسية المرتبطة بالجهاز (`v1.0 أ..د` ← `v1.1` ← `v1.2`).
3. **[HISN_ONLINE_PLAN_AR_v1.1.md](./HISN_ONLINE_PLAN_AR_v1.1.md) (`HISN Online v1.0 — O1..O6`):** طبقة الأونلاين الاختيارية (`Mode E`).
