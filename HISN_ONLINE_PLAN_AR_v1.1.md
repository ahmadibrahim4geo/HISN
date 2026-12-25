# خطة حِصْن | HISN Online — الإصدار 1.0 (مسار O1..O6 — بعد المراجعة الهندسية)

خطة تكميلية للخطة الأساسية [HISN_MASTER_PLAN_AR.md](./HISN_MASTER_PLAN_AR.md) (v2.1). الطبقة **اختيارية** لكل منتج (تُفعَّل عبر `Mode E` في مهارة HISN)، والتراخيص الأوفلاين الدائمة (`HISN-LIC-V1`) لا تتأثر بها إطلاقًا.

> [!NOTE]
> **قاعدة صدق الحالة في `SKILL.md`:** حتى إتمام المراحل `O1–O3` فعليًا، تُصرِّح مهارة `HISN` بوضوح أن طبقة الأونلاين «مخطط معماري معتمد غير منفَّذ بعد»، ولا يدّعي الوكيل القدرة على إصدار تصاريح أونلاين جاهزة قبل إنجازها واختبارها.

---

## 1. نماذج البيع ومسار كل منها

| النموذج | ما يملكه العميل | الاتصال | السلوك عند انتهاء التصريح + السماح |
|---|---|---|---|
| **دائم أوفلاين** | `HISN-LIC-V1` (`schemaVersion: 1`) | لا يلزم | دائم (لا ينتهي) |
| **هجين (دائم مع فحص دوري)** | ترخيص `schemaVersion: 2` + تصريح `HISN-LEASE-V1` | دوري (`30+30` يومًا افتراضيًا) | يدخل **`VerificationPending`** (استمرار كامل مع تنبيه متزايد ومحاولات تجديد)، **ولا يُقفل أبدًا** إلا بإلغاء موقَّع (`HISN-REV-V1`/`HISN-DENY-V1`) أو تلاعب في الترخيص الأصلي |
| **اشتراك** | **تسجيل دخول بحساب (`OAuth2 + PKCE`) أو مفتاح تفعيل** + تصريح `HISN-LEASE-V1` | دوري (`7+7` أيام افتراضيًا) | `Expired` ← تُقفل المزايا المدفوعة فقط (وتبقى ملفات العميل قابلة للفتح والتصدير) |
| **تجربة (Trial)** | حساب أو طلب تجربة + تصريح قصير `HISN-LEASE-V1` | عند البدء ودوريًا (`14` يومًا بلا سماح) | `Expired` ← تُقفل المزايا المدفوعة |
| **عائم (Floating — شركات)** | تسجيل دخول بحساب الشركة أو مفتاح + تصريح مقعد قصير موقَّع `HISN-LEASE-V1` (`mode: Floating`) | مستمر بنبضات | تُقفل المزايا المدفوعة فور انتهاء مهلة المقعد المقاسة بساعة رتيبة (`Stopwatch`) |
| **موقع على سيرفر العميل** | ترخيص دومين موقَّع `HISN-DOMAIN-V1` | اختياري | حسب سياسة التحديثات/الانتهاء (تُنفَّذ في `O6`) |

### 1.1 وضعا التفعيل الأونلاين المدعومان (بنفس محرك التصاريح)
يدعم نظام الأونلاين **طريقتين متساويتين** لبدء التفعيل، وكلاهما ينتهي بإصدار نفس التصريح الموقَّع `HISN-LEASE-V1` ومفتاح الجهاز `HISN-POP-V1`:
1. **التفعيل بالحساب (`Account-Based Sign-In` — بدون إرسال أو إدخال أي كود):**
   - يضغط المستخدم «تسجيل الدخول للتفعيل / Sign In to Activate» داخل البرنامج ← يفتح **متصفح النظام الرسمي** بمسار **OAuth 2.0 Authorization Code + PKCE (RFC 7636)** عبر `http://127.0.0.1:<ephemeral_port>/callback`، أو **Device Authorization Grant (RFC 8628)** للبيئات المقيدة/بدون متصفح (مثل محطات AutoCAD/Citrix).
   - **قاعدة أمان إلزامية:** حظر استخدام WebView مدمج لكتابة كلمة المرور، وحظر حفظ كلمة مرور المستخدم داخل التطبيق؛ المتصفح النظامي يضمن دعم Passkeys وMFA وتسجيل الدخول الموحّد بأمان.
   - بعد نجاح الدخول، يستعلم التطبيق عن الباقات المتاحة للحساب (`GET /v1/me/entitlements`) ويختار الباقة (إن تعددت)، ثم يستدعي `POST /v1/activations` بـ `Authorization: Bearer <short-lived access_token>` + `HISN-REQ-V1` + `devicePopPublicKey` + `Idempotency-Key`.
   - **ميزة تشغيلية:** يتمكن العميل لاحقًا من إدارة أجهزته وتحرير «الجهاز الميت» مباشرة من حسابه على الويب دون تذكرة دعم!
2. **التفعيل بمفتاح (`Key-Based Activation`):**
   - مناسب للبيع المباشر دون إنشاء حساب مسبق أو للموزعين/الشركات؛ يدخل العميل مفتاح الـ 25 خانة (`Crockford Base32`) فيستدعي `POST /v1/activations` بنفس البروتوكول.
- *ملاحظة:* في كلتا الطريقتين، **التجديد الدوري (`refresh`) يعتمد على توقيع `HISN-POP-V1` بمفتاح الجهاز** ولا يتطلب إبقاء المستخدم مسجَّل الدخول بالمتصفح، ويواصل البرنامج العمل أوفلاين طوال مدة `HISN-LEASE-V1` + السماح.

> [!TIP]
> **فصل نطاق SaaS:** بناء تطبيقات SaaS متعددة المؤسسات وحزمة OWASP ASVS (`O5`) ليس نظام ترخيص بحد ذاته؛ يُفصل كمسار/مستند مرافق مستقل لاحقًا حتى تبقى `HISN Online` مركّزة ومضبوطة النطاق على الترخيص.

---

## 2. المعمارية والبنية التحتية

```mermaid
flowchart LR
    App[برنامج العميل\nDesktop / CAD Plugin] -->|HTTPS + HISN-POP-V1| API[HISN License API\nASP.NET Core .NET 10]
    Pay[بوابة الدفع] -- Webhook Raw Body + Signature --> API
    API --> DB[(PostgreSQL)]
    API --> Signer[ISigningProvider\nKMS أو خدمة توقيع معزولة]
    Admin[CLI الإدارة / لوحة الإدارة المعزولة + MFA] --> API
    Cron[مهام المطابقة وتنظيف Nonce والمقاعد] --> DB
    Cron --> Pay
```

- **التقنية المقترحة:** `ASP.NET Core (.NET 10 LTS)` بنمط **Modular Monolith** (`Catalog`, `Licensing`, `Seats`, `Revocations`, `Billing`, `Admin`, `Audit`) + `PostgreSQL`.
- **البيئات المعزولة:** `Development` و`Staging` و`Production` بمفاتيح وقواعد بيانات وWebhooks مستقلة تمامًا.
- **بيئات الشبكة والمكاتب الهندسية (شاملة `net48` / AutoCAD):**
  - في `.NET Framework 4.8`: فرض `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12` صراحةً.
  - فرض `HTTPS` فقط لـ `apiBaseUrl`، ودعم تلقائي لـ Windows System Proxy / WinHTTP.
  - **حظر اتباع الـ Redirects خارج المضيف الأصلي** حتى لا تتسرب ترويسات توقيع `PoP`.
  - عدم تثبيت شهادة TLS الورقية (`No Leaf Pinning`)؛ الثقة الفعلية مبنية على التوقيع الرقمي لـ `HISN-LEASE-V1` فوق TLS القياسي.

---

## 3. هرم المفاتيح وعزل الأغراض وعقود التوقيع

### 3.1 الجذر البارد وشهادات مفاتيح السيرفر (`HISN-KEYCERT-V1`)
لتحقيق تدوير غير محدود لمفاتيح السيرفر دون تحديث العملاء ودون تجميع `primary` و`standby` في نفس نطاق الاختراق:
- **مفتاح الجذر الأوفلاين (`offline_root` — محفوظ باردًا كخزنة المالك ولا يصل للسيرفر):** يدمج العميل مفتاحه العام، ويوقّع الجذر **شهادات مفاتيح السيرفر** (`HISN-KEYCERT-V1`):
  - المدخل الموقَّع: `UTF8("HISN-KEYCERT-V1|" + alg + "|" + rootKid + "|" + payloadB64)`
  - الحمولة: `{ "schemaVersion": 1, "kid", "publicKeySpkiB64", "alg": "RSAPSS-SHA256", "purposes": ["HISN-LEASE-V1","HISN-REV-V1","HISN-DENY-V1","HISN-UNLOCK-V1"], "notBeforeUtc", "notAfterUtc" }`.
- يتحقق العميل من شهادة مفتاح السيرفر بمفتاح الجذر المدمج، ثم يتحقق من التصريح/الإلغاء بمفتاح السيرفر (مع إبقاء `server_standby` كخيار بديل في نطاق ثقة مستقل مثل HSM/ملف مشفّر بارد عند الحاجة).
- **عزل `ISigningProvider` في التشغيل:** دعم `Azure Key Vault` / `AWS KMS` (كلاهما يدعم `PS256` بملح 32 وتصدير SPKI DER لحساب `kid`)، مع خيار **خدمة توقيع معزولة في عملية/حاوية منفصلة** (بمفتاح مشفّر وكلمة سر من Secret Manager) كبداية منخفضة التكلفة أفضل بكثير من إبقاء المفتاح داخل عملية الـ API، و`EncryptedFileSigner` لـ `dev/staging` فقط.

### 3.2 جدول عزل الأغراض الموحّد (`Key Purpose Pinning` — Fail-Closed)

| نوع المفتاح | مكان الحفظ | الأغراض المسموحة حصرًا | قاعدة الأمان الحرجة |
|---|---|---|---|
| **`owner_offline`** | خزنة المالك الأوفلاين (`HISN-VAULT-V1`) | `HISN-LIC-V1` · `HISN-UNLOCK-V1` (أوفلاين) · `HISN-DOMAIN-V1` · `HISN-KEYCERT-V1` | لا يصل للسيرفر أبدًا؛ اختراق السيرفر لا يسمح بتزوير ترخيص أوفلاين دائم! |
| **`server_cert_key`** (موقّع من `owner_offline` / `offline_root`) | KMS / خدمة توقيع معزولة | `HISN-LEASE-V1` · `HISN-REV-V1` · `HISN-DENY-V1` · `HISN-UNLOCK-V1` (أونلاين) | يُرفض فورًا إذا استُخدم لتوقيع `HISN-LIC-V1` أو `HISN-DOMAIN-V1` أو `HISN-KEYCERT-V1` |

- **معاملات التوقيع الموحدة (100% متطابقة مع v2.1):** `RSA-PSS-SHA256` مع `MGF1-SHA256` و`saltLength = 32`، ترميز `base64url` بدون `=`, و`kid` = أول 16 خانة hex من `SHA-256(SubjectPublicKeyInfo DER)`.
- **قاعدة `notBeforeUtc` الموحّدة (أوفلاين وأونلاين):** تُضبط دائمًا إلى **`issuedAtUtc - 15 minutes`** (هامش انحراف ساعة `skew`) حتى لا يُرفض عميل ساعته متقدمة بضع دقائق بـ `NotYetValid`.

### 3.3 عقد التصريح الموقَّع (`HISN-LEASE-V1`)
- **المدخل الموقَّع:** `UTF8("HISN-LEASE-V1|" + alg + "|" + kid + "|" + payloadB64)` (مصحوبًا بشهادة المفتاح `serverKeyCert` عند التدوير).
- **حقول الـ Payload الإلزامية:**
  - `schemaVersion`: `1`
  - `leaseId`, `activationId`, `entitlementId`, `licenseId` (**إلزامي في وضع `Hybrid`** ويجب تطابقه مع `licenseId` في ترخيص v2؛ و`null` في الاشتراك الخالص)
  - `productId`, `planId`, `licenseMode` (`"Hybrid" | "Subscription" | "Trial" | "Floating"`)
  - `hwidVersion`: `"v1"`, `hwidMatchPolicy`: `"anchored_v1" | "strict"`, `hwidComponents`: `{ "a", "b", "c", "d" }`
  - `features`, `edition`
  - `issuedAtUtc` (وقت السيرفر الموثوق)، `notBeforeUtc` (`issuedAtUtc - 15m`)، `leaseExpiresAtUtc`، `graceEndsAtUtc`، `subscriptionEndsAtUtc` (`null` للهجين)
  - `revocationSeq`, `nonce` (الصدى المطابق لطلب العميل)، `minAppVersion` (اختياري)

### 3.4 عقد الإلغاء والرفض الموقَّع (`HISN-REV-V1` و`HISN-DENY-V1`)
- **القاعدة الذهبية:** ردود الأخطاء العادية (`hisn-api-error.v1`) هي JSON غير موقَّع؛ **لا يجوز للعميل الانتقال إلى `Revoked` إلا عبر حزمة/رفض موقَّع** (`HISN-REV-V1` أو `HISN-DENY-V1`). أكواد `429` و`503` (مثل تعطل KMS) لا تُقفل العميل أبدًا.
- **`HISN-REV-V1` (قائمة الإلغاء):**
  - المدخل الموقَّع: `UTF8("HISN-REV-V1|" + alg + "|" + kid + "|" + payloadB64)`
  - الحقول: `schemaVersion`, `seq` (رتيب من `BIGSERIAL` — الفجوات مقبولة لأن المطلوب رتابة لا استمرارية), `mode` (`"snapshot" | "delta"`), `baseSeq`, `issuedAtUtc`, `expiresAtUtc` (عمر قصير 7–14 يومًا لقبول تحديث جديد فقط), `entries` (`targetType: "licenseId"|"activationId"|"entitlementId"|"kid"`, `targetId`, `reason`, `revokedAtUtc`).
  - **التوسع والاستمرارية أوفلاين:** يدعم السيرفر `Snapshot` مضغوط بـ `ETag` + `Delta` منذ `seq`. يحفظ العميل آخر لقطة إلغاء مُطبَّقة و`lastSeenRevSeq` في المخزن المزدوج **ويستمر في تطبيقها أوفلاين حتى بعد مرور `expiresAtUtc`**؛ `expiresAtUtc` يمنع قبول حزمة قديمة كـ «تحديث حديث» فقط.
  - **إلغاء `kid` مسروق:** يُنشر داخل `HISN-REV-V1` موقّعًا بالمفتاح البديل أو الجذر البارد (العملاء المنقطعون تمامًا يظلون ثغرة حتى انتهاء تصاريحهم — قيد بنيوي معلن في `THREAT_MODEL.md`).
- **`HISN-DENY-V1` (رفض فوري موقَّع لتفعيل محدد):** يُعاد مع رد `403` عند إلغاء تفعيل/اشتراك بعينه، ويحمل `activationId`, `licenseId`, `reason`, `nonce`, `issuedAtUtc` ليكون إثباتًا تشفيريًا قاطعًا للعميل.

### 3.5 عقد النسخة الهجينة (`schemaVersion: 2`)
- الترخيص الهجين يوقّعه **`owner_offline`** بـ `schemaVersion: 2` ويضيف `onlinePolicy`:
  `{ "mode": "hybrid_check", "checkIntervalDays": 30, "graceDays": 30, "requireInitialActivation": false, "apiBaseUrlOverride": null }`
  - **`apiBaseUrlOverride` اختياري فقط**؛ العنوان الافتراضي + قائمة العناوين الاحتياطية تُدمج وقت بناء التطبيق حتى لا يكسر تغيير الاستضافة التراخيص الموقّعة!
  - يلتزم السيرفر بألا يصدر تصريحًا أقصر من `checkIntervalDays` الموقّع في العقد.
  - **دلالة `features` في الهجين:** الفعّال هو `features` الترخيص الموقَّع أساسًا، ويمكن للسيرفر عبر `HISN-LEASE-V1` إضافة ترقيات مدفوعة فقط (أو إلغاء الترخيص بالكامل عبر `HISN-REV-V1`).
  - نسخ `v1` ترفض `schemaVersion: 2` تلقائيًا (Fail-Closed). وعند إيقاف الخدمة مستقبلًا، يصدر المالك ملف `v1` دائم أوفلاين كخطة استمرارية.

---

## 4. نموذج البيانات (`PostgreSQL`) وسلامة القيود

| الجدول | أهم الحقول وضوابط السلامة |
|---|---|
| `customers` | `id`, `email` (موحّد الحروف), `name`, `organization`, `country`, `provider_customer_id`, `created_at_utc`, `deleted_at_utc` |
| `products` / `plans` | `product_id`, `plan_id`, `features_json`, `max_devices` (افتراضي `2`), `max_seats`, `seat_scope` (`per_device`\|`per_session`), `lease_days`, `grace_days`, `monthly_transfer_limit` (افتراضي `3`) |
| `entitlements` | `id`, `customer_id`, `plan_id`, `status`, `current_period_end_utc`, `revoked_at_utc` |
| `subscriptions` / `invoices` | `provider`, `provider_subscription_id` (`UNIQUE`), `entitlement_id`, `status`, `last_provider_event_utc`, `invoice_ref` |
| `license_keys` | `id`, `entitlement_id`, `key_hash` (**`v1$` + HMAC-SHA256 بـ Pepper مُصدَّر من KMS/Env**), `key_last4`, `status`, `created_at_utc` |
| `activations` | `id`, `entitlement_id`, `hwid_components_json`, `device_fingerprint`, `device_pop_public_key_spki`, `app_version`, `status`, `last_seen_utc`, `deactivated_at_utc`, `release_type` (`self_pop`\|`dead_device_otp`\|`admin_cli`) — **قيد فريد جزئي:** `UNIQUE(entitlement_id, device_fingerprint) WHERE status='active'` |
| `pop_nonces` | `activation_id`, `nonce`, `expires_at_utc` — **قيد فريد مركزي:** `UNIQUE(activation_id, nonce)` لمنع إعادة البث عبر عدة نسخ API + مهمة تنظيف دورية |
| `idempotency_records` | `idempotency_key`, `route`, `request_sha256`, `response_status`, `response_body`, `expires_at_utc` (24 ساعة) |
| `seats` | `id`, `entitlement_id`, `activation_id`, `session_id`, `acquired_at_utc`, `last_heartbeat_utc`, `expires_at_utc` — قيد فريد جزئي لوضع `per_device` على `(entitlement_id, activation_id)` |
| `revocations` | `seq` (`BIGSERIAL`), `target_type`, `target_id`, `reason`, `created_at_utc`, `actor_id` |
| `payment_events` | `provider`, `event_id` (`UNIQUE(provider, event_id)`), `event_created_utc`, `status`, `raw_payload`, `payload_sha256`, `processed_at_utc` |
| `audit_log` | `seq` (`BIGSERIAL` بإدراج متسلسل/قفل), `actor_type`, `actor_id` (بلا PII), `action`, `target`, `reason`, `timestamp_utc`, `prev_hash`, `entry_hash` + **نقطة تثبيت يومية موقّعة (`audit_checkpoints`) بمفتاح السيرفر أو تصدير WORM خارجي** |

**مفتاح التفعيل:** 25 خانة عشوائية بترميز **Crockford Base32** (125 بت إنتروبيا + خانة تحقق)، يُعرض مرة واحدة ويُخزَّن مجزّأً بـ `HMAC-SHA256` مع مقارنة ثابتة الزمن.

---

## 5. دورة حياة الترخيص وحارس الزمن

### حالات العميل

| الحالة | المعنى | السلوك الإلزامي |
|---|---|---|
| `Unactivated` | لا يوجد تصريح صالح | شاشة التفعيل (المساعدة ونسخ HWID متاحة دائمًا) |
| `Active` | تصريح صالح وسارٍ | المزايا حسب الباقة/الترخيص |
| `Grace` | انتهى التصريح ضمن السماح | يعمل كاملًا مع تنبيه هادئ وإعادة محاولة بالخلفية |
| `VerificationPending` | *(الهجين فقط)* انتهى التصريح + السماح دون تواصل | يعمل كاملًا مع تنبيه متزايد ومحاولات تجديد عند الإقلاع/يوميًا، ولا يُقفل إلا بإلغاء موقَّع |
| `Expired` | *(الاشتراك/التجربة/العائم)* انتهى السماح أو الاشتراك | قفل المزايا المدفوعة فقط |
| `Revoked` | وصل إثبات إلغاء موقَّع (`HISN-REV-V1` / `HISN-DENY-V1`) | قفل فوري للمزايا المدفوعة مع رمز مرجعي للدعم |

> [!IMPORTANT]
> **قاعدة حماية بيانات المستخدم:** ملفات العميل ومشاريعه تظل دائمًا قابلة للفتح والتصدير حتى في `Expired` و`Revoked`.

### التجديد وحل «فخ الساعة المعطوبة»
- الافتراضات القابلة للضبط: اشتراك `7+7` أيام، هجين `30+30` يومًا، تجربة `14` يومًا بلا سماح، `max_devices = 2`، `monthly_transfer_limit = 3`.
- يبدأ التجديد تلقائيًا في منتصف مدة التصريح في الخلفية بـ `Exponential Backoff + Jitter`.
- **تعافي الساعة المعطوبة (`serverTimeOffset`):**
  - يحفظ العميل `serverTimeOffset = serverTimeUtc - localUtcNow` من آخر رد موقَّع (أو يستلمه داخل رد خطأ `CLOCK_SKEW_TOO_LARGE` لإعادة محاولة واحدة فورية موقّعة بـ `localUtcNow + offset`).
  - بمجرد نجاح تجديد تصريح `HISN-LEASE-V1` موقَّع بـ `nonce` مطابق، يحدّث `issuedAtUtc` علامة `lastSeenUtc` في المخزن المزدوج ويشفي حالة `ClockTampered` تلقائيًا دون تدخل بشري!

---

## 6. عقد الـ API وبروتوكول `HISN-POP-V1` وتحرير الجهاز الميت

| Endpoint | الوظيفة | الحماية / القواعد |
|---|---|---|
| `GET /v1/me/entitlements` | جلب باقات وأجهزة الحساب بعد تسجيل الدخول (وضع الحسابات) | `Bearer <OAuth2 PKCE Access Token>` (قصير العمر) |
| `POST /v1/activations` | تفعيل جهاز جديد وإصدار أول تصريح | **إما** `Bearer Token` (وضع الحسابات + `entitlementId`) **أو** `Activation Key` (وضع المفاتيح) + `HISN-REQ-V1` + `devicePopPublicKey` + `Idempotency-Key` |
| `POST /v1/leases/refresh` | تجديد التصريح وفحص الإلغاءات | `HISN-POP-V1` + `nonce` جديد |
| `DELETE /v1/activations/{id}` | تحرير جهاز حي (نقل ترخيص) أو تحرير جهاز ميت من حساب العميل | `HISN-POP-V1` (من الجهاز الحي) **أو** `Bearer Token` (من حساب العميل بعد تحقق/MFA لتحرير جهاز ميت) + `monthly_transfer_limit` |
| `POST /v1/activations/{id}/release-request` & `confirm` | **تحرير «الجهاز الميت» (قرص تالف/ويندوز جديد/لابتوب مفقود)** | تحقق بريد/OTP للعميل (أو أمر CLI `hisn-admin release-activation` في MVP) + تسجيل `audit_log` + سقف طوارئ منفصل |
| `POST /v1/trials` | بدء تجربة محدودة | `HISN-REQ-V1` + تحقق بريد + `Rate Limit` صارم |
| `POST /v1/seats` · `PUT /v1/seats/{id}` · `DELETE` | حجز ونبض وتحرير مقعد عائم | `HISN-POP-V1` + قفل ذري PostgreSQL + يُعيد تصريحًا قصيرًا موقَّعًا `HISN-LEASE-V1` |
| `GET /v1/revocations?since={seq}` | جلب حزمة الإلغاء `HISN-REV-V1` | قابل للتخزين بـ `ETag` (Snapshot/Delta) |
| `POST /v1/webhooks/{provider}` | أحداث الدفع | Raw-Body verify + ≤ 5m + `UNIQUE(provider, event_id)` + Out-of-Order Guard |

### مواصفة `HISN-POP-V1` المغلقة (بلا تضارب ترميز)
- **مفتاح الجهاز (`PoP`):** يستخدم **`RSA-PSS-SHA256` (`saltLength = 32`, مفتاح 2048 بت)** — نفس الخوارزمية المعتمدة في الخطة الأساسية لتجنب تمامًا اختلاف ترميز ECDSA (`DER` مقابل `IEEE P1363`) بين `.NET` و`Python` و`Node`! يُولَّد المفتاح محليًا عند التفعيل ويُحفظ بـ DPAPI/OS Keychain ويُرسَل `SubjectPublicKeyInfo` فقط للسيرفر.
- **المدخل الموقَّع بدقة (له متجهات اختبار ذهبية في `test-vectors/`):**
  ```text
  UTF8("HISN-POP-V1|" + UPPER(METHOD) + "|" + CANONICAL_PATH_AND_SORTED_QUERY + "|" + activationId + "|" + ISO8601_UTC_SECONDS + "|" + nonce + "|" + LOWER_SHA256_HEX(rawBodyBytes))
  ```
  - `CANONICAL_PATH_AND_SORTED_QUERY`: المسار النسبي بدءًا من `/v1/...` (بعد إزالة أي base path لـ Reverse Proxy وإزالة الشرطة النهائية)، متبوعًا بـ `?` ومعاملات query مرتبة أبجديًا إن وجدت.
  - الجسم الفارغ (`GET`/`DELETE`): `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
  - نافذة القبول: `±5` دقائق (مع تعويض `serverTimeOffset` عند العميل) + حجز `nonce` مركزيًا في جدول `pop_nonces`.
- **حسم قاعدة `Idempotency-Key` مع `nonce`:**
  - يلتزم العميل بإعادة إرسال **نفس الزوج `(Idempotency-Key, nonce)`** عند إعادة المحاولة بعد timeout لنفس العملية المنطقية.
  - إذا استقبل السيرفر نفس `Idempotency-Key` بـ `request_sha256` مطابق، يعيد الرد الموقَّع المخزَّن؛ وإذا اختلف `nonce` أو جسم الطلب تحت نفس `Idempotency-Key` يرفض بـ `409 IDEMPOTENCY_CONFLICT`.
- **ذرية المقاعد العائمة وقياس المهلة:**
  - القفل بـ `SELECT ... FOR UPDATE` على صف `entitlements` (أو `pg_advisory_xact_lock`) + تنظيف المقاعد المنتهية + دعم `per_device` (نافذتا AutoCAD على نفس الجهاز = مقعد واحد) مقابل `per_session`.
  - يقيس العميل عمر المقعد محليًا بساعة رتيبة (`Stopwatch`) + `serverTimeOffset` لا بساعة الحائط.
- **رموز الأخطاء الثابتة (`hisn-api-error.v1`):**
  `KEY_INVALID` · `DEVICE_LIMIT` · `TRANSFER_LIMIT_REACHED` · `REVOKED` · `SUBSCRIPTION_ENDED` · `NO_SEAT` · `UPDATE_REQUIRED` · `CLOCK_SKEW_TOO_LARGE` · `IDEMPOTENCY_CONFLICT` · `RATE_LIMITED` · `SERVICE_UNAVAILABLE`. (كل رد يحمل `errorCode`, `messageKey`, `retryAfterSeconds`, `serverTimeUtc`, `supportRefId`).

---

## 7. منع إساءة الاستخدام

| الإساءة | المعالجة | الحد المعلن بصدق |
|---|---|---|
| مشاركة المفتاح | `max_devices=2` + `monthly_transfer_limit=3` + تنبيهات الإدارة | لا يمنع تبادل جهاز فعلي واحد |
| تكرار التجربة | بصمة `HISN-HWID-V1` + تحقق بريد + حظر البريد المؤقت | يمكن تجاوزه بـ VM وبريد جديد (رادع اقتصادي لا مطلق) |
| تخمين المفاتيح | 125 بت إنتروبيا + `Rate Limiting` متعدد المستويات (IP + بادئة) | غير قابل للتخمين عمليًا |
| سيرفر مزيف / MITM | توقيع `HISN-LEASE-V1` بشهادة السيرفر المثبتة بالجذر، ليس HTTPS وحده | يتطلب اختراق الجذر أو تعديل ملف العميل |
| إعادة بث رد قديم | `nonce` في `pop_nonces` المركزي + `leaseExpiresAtUtc` + `seq` في `HISN-REV-V1` | مغلق تشفيريًا |
| تعديل البرنامج | تعتيم + `Authenticode` + نقل المزايا الحساسة للسيرفر إن لزم | لا يمنع المهاجم الخبير محليًا (`THREAT_MODEL.md`) |

---

## 8. الدفع والاشتراكات والالتزام التجاري والقانوني

- واجهة `IPaymentProvider` مجردة:
  - **مصر:** Paymob / Fawry / InstaPay (بطاقات + محافظ + فوري) مع الانتباه لمتطلبات **الفاتورة الإلكترونية (ETA)** في مبيعات B2B المحلية.
  - **دوليًا:** Paddle أو Lemon Squeezy (بصفتهما Merchant of Record لتحمل ضرائب القيمة المضافة والفواتير الدولية).
  - **في الـ MVP:** تحويل/دفع يدوي وإصدار المفاتيح عبر `hisn-admin` CLI.
- **موثوقية الـ Webhooks:** تحقق Raw Body + نافذة ≤ 5 دقائق + `UNIQUE(provider, event_id)` + **Out-of-Order Guard** (مقارنة `event_created_utc` بـ `last_provider_event_utc`) + **Reconciliation Job** كل 6–24 ساعة.
- الحالات: `trialing` · `active` · `past_due` · `canceled` · `refunded`. الإلغاء يبقي الخدمة لنهاية الفترة المدفوعة؛ الاسترداد يصدر إلغاءً حسب السياسة المعلنة. **PCI Scope = SAQ-A فقط (صفر بيانات بطاقات).**
- **الوثائق القانونية والخصوصية (قانون 151 لسنة 2020 — اللائحة التنفيذية نوفمبر 2025، انتهاء مهلة التوفيق نوفمبر 2026):**
  - **راجع محاميًا قبل الإطلاق** بشأن: ترخيص/تصريح مركز حماية البيانات، `DPO`، **نقل البيانات خارج مصر** (أثره على اختيار الاستضافة)، ومهلة الإبلاغ عن الاختراق.
  - إعداد **EULA** + **سياسة الخصوصية** + **سياسة الاسترداد والإلغاء** قبل أول عملية بيع.
  - **Privacy by Design:** أقل PII ممكنة (بريد + اسم فقط)، عدم تخزين IP خام طويلًا، تصدير وتجهيل بيانات العميل عند الطلب، حظر تسجيل المفاتيح أو الرموز أو الإيميلات في Logs.

---

## 9. التشغيل والمراقبة وخطة الحوادث (واقعية وقابلة للتنفيذ)

- نسخ احتياطي مشفّر يومي + `PITR` لـ `PostgreSQL` مع **اختبار استعادة (Restore Drill)** شهري.
- مراقبة: فشل التفعيل/التجديد، زمن الاستجابة، تأخر Webhooks، `RATE_LIMITED`، وقرب انتهاء الشهادات (`HISN-KEYCERT-V1`).
- **دليل الحوادث (`Runbooks`):**
  1. **توقف السيرفر:** يستمر العملاء طوال التصريح + السماح (`7+7` اشتراك، `30+30` هجين + `VerificationPending`). *تنبيه:* تعديل السماح لا يغيّر التصاريح الصادرة سابقًا.
  2. **تسريب مفتاح السيرفر:** إصدار شهادة مفتاح سيرفر جديدة من `offline_root` فورًا، نشر إلغاء الـ `kid` المسروق في `HISN-REV-V1` موقّعًا بالمفتاح الجديد/الجذر، وتدوير `ISigningProvider`. *(مفتاح المالك الأوفلاين سليم 100%.)*
  3. **اختراق قاعدة البيانات (حسم صريح لمعضلة `Pepper`):**
     - بما أن `HMAC-SHA256` أحادي الاتجاه فلا يمكن إعادة تجزئة المفاتيح القديمة بـ `Pepper` جديد دون المفاتيح الخام.
     - **القرار المعتمد:** استخدام `Pepper` مُصدَّر (`v1$`, `v2$`) بحيث أي اختراق للقاعدة يستلزم **إبطال وإعادة إصدار المفاتيح غير المفعّلة/المتأثرة** وتدوير `v2` للجديد، بينما **التفعيلات النشطة تظل محمية بمفتاح `PoP` الخاص الموجود على أجهزة العملاء وحدهم**، مع إبطال الجلسات الإدارية وتنفيذ الإبلاغ القانوني خلال المهلة النظامية.

---

## 10. تكامل المهارة ومسار التنفيذ الواقعي (`O1..O6`)

### مصفوفة الاختبارات السلبية الإلزامية (`DoneProof Online` — 16 اختبارًا)
1. توقيع `HISN-LIC-V1` بمفتاح السيرفر → رفض (`KeyPurposeMismatch`).
2. شهادة مفتاح سيرفر منتهية أو غير موقَّعة من `offline_root` → رفض.
3. إعادة بث تصريح بـ `nonce` مختلف → رفض (`NonceMismatch`).
4. حزمة إلغاء قديمة `seq < lastSeenRevSeq` أو منتهية كـ «تحديث» → رفض التحديث مع استمرار تطبيق آخر لقطة محليًا.
5. حزمة إلغاء موقَّعة بمفتاح بديل/شهادة جديدة بعد التدوير → تُقبل وتُلغي `kid` القديم.
6. رد خطأ HTTP `REVOKED` **غير موقَّع** → **لا يُقفل العميل** (التغيير محصور بالموقَّع فقط).
7. تعطل KMS (`503`) أو `429` → لا يُخرج العميل من `Active`/`Grace`.
8. تصريح هجين منسوب لـ `licenseId` مختلف → رفض (`LicenseIdMismatch`).
9. انتهاء `30+30` في الهجين دون إنترنت → ينتقل إلى `VerificationPending` ولا يُقفل.
10. عميل بساعة منحرفة 30 دقيقة (أو `ClockTampered`) → يعوّض `serverTimeOffset` وينجح التجديد ويشفي حالته تلقائيًا.
11. Retry بنفس `Idempotency-Key` ونفس `nonce` → نفس الرد وتفعيل واحد؛ ومع `nonce` مختلف → `409 IDEMPOTENCY_CONFLICT`.
12. طلب `refresh`/`DELETE` بدون `PoP` صحيح أو بـ `nonce` مكرر أو خارج `±5` دقائق → `401`.
13. تحرير «الجهاز الميت» عبر OTP أو `hisn-admin` → يحرر المقعد ويُسجَّل في `audit_log` دون الحاجة لتوقيع الجهاز التالف.
14. 20 طلب حجز مقعد متزامن لخطة ذات 3 مقاعد → نجاح 3 ورفض 17 بـ `NO_SEAT`؛ ونافذتان على نفس الجهاز في وضع `per_device` = مقعد واحد.
15. Webhook مزور / مكرر / متأخر بغير ترتيب → رفض المزور، وتجاهل المكرر، وعدم تراجع الحالة بالمتأخر.
16. اختبار تزامن لإدراج سلسلة `audit_log` + التحقق من سلامة الـ hash chain وتوقيع الـ checkpoint اليومي.
17. تفعيل بحساب عبر `OAuth2 + PKCE` برمز `code_verifier` خاطئ أو `redirect_uri` غير `127.0.0.1` → رفض فوري.
18. محاولة تفعيل `entitlementId` مملوك لحساب آخر باستخدام `Bearer Token` صالح → رفض `403/404` (منع IDOR).

### مسار التنفيذ المرحلي الواقعي

| المرحلة | نطاق العمل | معيار القبول (`DoneProof`) |
|---|---|---|
| **O1** | نموذج تهديد الأونلاين + عقود `HISN-KEYCERT-V1` و`HISN-LEASE-V1` و`HISN-REV-V1` و`HISN-DENY-V1` و`HISN-POP-V1` و`schemaVersion 2` + `schemas/` + `test-vectors/` | نسخ `v1` ترفض `schemaVersion 2`؛ والمتجهات الذهبية تثبت `PoP` و`Purpose Pinning` عبر اللغات. |
| **O2** | `License API` (`activations`, `leases/refresh`, `DELETE`, `PoP` بـ RSA-PSS، `pop_nonces` المركزي، `Idempotency-Key`) + تكامل عميل `.NET 10` | اجتياز اختبارات الانقطاع، السماح، `VerificationPending` للهجين، تعافي الساعة المعطوبة، وإعادة المحاولة. |
| **O3-lite (MVP)** | `hisn-admin` CLI (إصدار مفاتيح يدوي، **تحرير الجهاز الميت**، إلغاء موقَّع `HISN-REV-V1`، وتثبيت `audit_log`) — بلا لوحة ويب بعد | الإلغاء يصل في التجديد التالي، القائمة القديمة تُرفض، والجهاز الميت يُحرَّر بأمان وبسجل موثق. |
| **O3-web + O4** | لوحة إدارة ويب مبسطة (+ MFA) + `IPaymentProvider` (Paymob/Paddle) + Webhooks + Out-of-Order Guard + Reconciliation | Webhook مزور/مكرر/متأخر مجتازة بالكامل، وتدوير مفتاح السيرفر بشهادة جديدة يعمل بلا انقطاع. |
| **O6** | المقاعد العائمة الذرية (بتصاريح موقَّعة و`Stopwatch`) + ترخيص الدومين `HISN-DOMAIN-V1` | طلبات متزامنة لا تتجاوز العدد، وتعطل جهاز يحرر مقعده تلقائيًا بعد المهلة. |
| **مسار منفصل (لاحقًا)** | `O5` — حزمة تطبيقات SaaS متعددة المؤسسات (RLS + OWASP ASVS) في مستند/مهارة مستقلة | يُفتح فقط عند وجود منتج SaaS فعلي. |

> **أصغر نسخة مفيدة للإطلاق (`MVP Online`):** **`O1 + O2 + O3-lite`** لمنتج واحد ونموذج واحد (مثل `SmartGully` على `.NET 10` — اشتراك `7+7` أو هجين `30+30`) مع إصدار يدوي للمفاتيح، واستضافة VPS/PaaS أوروبي صغير مع PostgreSQL مُدارة وPITR، وتقليل PII لأدنى حد لحين مراجعة المحامي.
