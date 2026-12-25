# 🛡️ BECETTI MOBILE GUARD

[![Android Build & Test](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/actions/workflows/android.yml/badge.svg?branch=arena%2Fd2124d9f-becetti-mobile-guard)](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/actions/workflows/android.yml)
[![Backend Tests](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/actions/workflows/backend.yml/badge.svg?branch=arena%2Fd2124d9f-becetti-mobile-guard)](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/actions/workflows/backend.yml)
[![Latest Release](https://img.shields.io/github/v/release/Ahmedbecett/BECETTI-MOBILE-GUARD)](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/releases)


**Detect • Prevent • Contain • Protect** — اكشف • امنع • احتوِ • احمِ

منصة أمن سيبراني أندرويد متقدمة لحماية المستخدمين في الجزائر (قابلة للتوسع دولياً)
من البرمجيات الخبيثة، التصيّد، احتيال SMS والاحتيال المالي — مع أولوية قصوى لحماية
**بريدي موب (BaridiMob)** و**البطاقة الذهبية Edahabia** من التطبيقات المزيفة والرسائل الاحتيالية.

> المبدأ الذهبي للمنتج: **لا ندّعي أبداً أن تهديداً تم تحييده ما لم يتم التحقق فعلياً من ذلك.**
> ولا نطلب أبداً كلمة سر بنكية أو PIN أو CVV أو رمز OTP — أبداً.

![BECETTI MOBILE GUARD icon](assets/branding/icon-source.png)

## ما تم بناؤه فعلياً في هذا المستودع

### 📱 تطبيق Android — `android/`
Kotlin + Jetpack Compose + Room + WorkManager، معمارية نظيفة (core/data/ui)، دعم عربي RTL كامل + فرنسية/إنجليزية، ثيم داكن/فاتح مستوحى من الأيقونة.

| الشاشة / الوحدة | الحالة |
|---|---|
| Splash + لوحة أمان Dashboard | ✅ |
| **فحص الرسائل SMS** (عربي، دارجة جزائرية، Arabizi، فرنسية، إنجليزية) — محلي 100% | ✅ |
| **فحص الروابط URL** (انتحال نطاقات بريد الجزائر، Typosquat، مختصرات، IP، Punycode…) | ✅ |
| **BECETTI BANKING SHIELD** — حماية BaridiMob/Edahabia، نطاقات رسمية موثقة، تعليمات الاسترداد | ✅ |
| فاحص التطبيقات + مدقق الأذونات (انتحال بنكي، Accessibility، Device Admin، مستمع الإشعارات، تركيبات التجسس) | ✅ |
| مركز الدفاع النشط — إجراءات احتواء مدعومة رسمياً عبر إعدادات أندرويد + **تحقق بعد الإزالة** | ✅ |
| وضع الطوارئ — تصنيف النطاق (تطبيق / حساب / جهاز) + خطوات استرداد + تقرير | ✅ |
| تقارير الحوادث + الخصوصية (حذف كل البيانات المحلية) | ✅ |
| **جدار حماية VPN محلي** (بدون روت، بدون أي خادم) — تصفية DNS محلية، رفض RST/ICMP، قطع إنترنت تطبيقات مختارة | ✅ |
| **حارس الروابط Link Guard** — فحص روابط المحادثات على الشاشة محلياً قبل النقر (عبر خدمة الوصول الاختيارية) | ✅ |
| **مفتش الشبكة والواي فاي** — HTTPS المزوّد، ARP، البوابة، DNS، أدوات الالتقاط، شهادات CA المخصصة | ✅ |
| **سلامة الجهاز** — روت، تصحيح ADB، خيارات المطور، VPN نشط، أدوات MITM | ✅ |
| حماية الشبكة | ✅ (المحركات أعلاه) |
| الذكاء الاصطناعي | ⚠️ محرك قواعد حتمي الآن؛ طبقة ML خطة لاحقة تكمل القواعد ولا تستبدلها |

### 🛡️ محركات الحماية الحقيقية (على الجهاز، دون خادم)
كل محرك يستخدم واجهات أندرويد الرسمية SDK — بلا محاكاة تجميلية:

1. **Local VPN Firewall** (`service/vpn/FirewallVpnService.kt`): واجهة TUN عبر `VpnService` تلتقط حركة الجهاز،
   تُحوَّل الجلسات عبر مآخذ محمية (`protect()` يمنع الحلقات). استعلامات DNS للنطاقات المحظورة تُجاب محلياً بـ NXDOMAIN،
   الوجهات المحظورة تُرفض بـ RST/ICMP، والتطبيقات المختارة تُقطع عن الإنترنت (بحث UID عبر `getConnectionOwnerUid`).
   الإحصاءات والأحداث تظهر لحظياً في شاشة «حماية الشبكة» وتُسجَّل كحوادث محلية.
   **قاعدة صلبة:** نطاقات Algérie Poste / BaridiMob الرسمية لا يمكن حظرها أبداً ببيانات الخلاصة (مدمجة في `FirewallRules`).
2. **Link Guard** (`GuardAccessibilityService` + `LinkGuardExtractor`): داخل تطبيقات محادثة محددة فقط (واتساب، تيليغرام…)
   تُستخرج الروابط المرئية وتُفحص بمحرك URL دون اتصال؛ التنبيه فوري والحوادث تُسجَّل **باسم النطاق فقط** — نصوص الرسائل لا تُحفظ ولا تُرسل.
3. **Device Integrity** (`DeviceScanner`): كشف الروت (سو/اختبار مفاتيح)، ADB، خيارات المطور، عدد شهادات CA المخصصة القابلة للقراءة، وأدوات التقاط معروفة (HttpCanary/PCAPdroid).
4. **Network & ARP Inspector** (`NetworkInspector`): يقرأ جدول ARP الحقيقي من `/proc/net/arp` ويكشف ارتباط IP البوابة بأكثر من عنوان MAC (تزوير ARP) مع تنبيه فوري، إضافة إلى البوابة وDNS والـ SSID من `ConnectivityManager`.
5. **APK & Permission Auditor** (`AppRiskEngine`): تعداد الحزم، تحليل أذونات خطرة موسّع يشمل ربط خدمات إمكانية الوصول/الإشعارات/التعبئة التلقائية (`BIND_*`) وإحصاءات الاستخدام والموقع في الخلفية، وتركيبات تجسس + بصمة توقيع SHA-256 مقابل القائمة الموثقة.
6. **OTP Guard / Watchdog** (مدقق الأذونات): قائمة التطبيقات المثبّتة **خارج Google Play** التي تملك قراءة SMS أو خدمة وصول أو مستمع إشعارات — إعداد سرقة OTP الكلاسيكي — مع زرّي فتح الإعدادات/الحذف المباشرين.
7. **Notification Guard** (`NotificationGuardService`, اختياري متوقف افتراضياً): يفحص روابط الإشعارات («بطاقتك محظورة») محلياً وينبّه فوراً. نص الإشعار **لا يُحفظ أبداً** (قد يحتوي OTP) — يُسجَّل اسم نطاق الرابط فقط.
8. **Transaction Shield** (مركز الدفاع): يعرف عبر `UsageStatsManager` إن كان BaridiMob في المقدمة الآن، ويكشف تطبيقات التحكم عن بُعد (AnyDesk/TeamViewer/AirDroid…) المثبّتة أو الشغّالة أثناء العمل البنكي، ويراقب التراكب فوق الشاشة البنكية لحظياً.
9. **App Integrity Check**: التحقق من حزمة BaridiMob الرسمية `ru.bpc.mobilebank.bpc` — البصمة الرقمية SHA-256 ومصدر التثبيت (Play حصراً). البصمة الرسمية لم تُسجَّل بعد عمداً حتى تُؤخذ من جهاز حقيقي؛ حتى ذلك الحين يُعرض الحكم «غير موثّقة بعد» مع بصمة الجهاز للمقارنة، ويُعلَّم أي تثبيت خارج Play كتلاعب.
10. **Wi-Fi Security**: تصنيف تشفير الشبكة الحالي (OPEN/WEP/…/WPA3) عند توفر إذن الموقع، مع رفع درجة الخطر والتنبيه على الشبكات المفتوحة والمخترَقة ARP.

> حدود صادقة للإصدار الحالي: تجزئة IP تُسقط، ICMP echo لا يُمرَّر، تصفية DNS-over-TCP لاستعلام أول اتصال — موثّقة في كود الخدمة.

**الخصوصية بالتصميم:** تحليل SMS يدوي (لصق/مشاركة) فقط — لا يُقرأ صندوق الرسائل سراً،
كل المحركات تعمل على الجهاز دون اتصال، ومعاينات الحوادث تُقتطع وتُنزع منها الأرقام.

### 🖥️ خادم Threat Intelligence — `backend/`
FastAPI + PostgreSQL (أو SQLite محلياً) + لوحة إدارة:
- `GET /v1/threat-intel` — الخلاصة التي يستهلكها التطبيق (**الموثقة فقط**)
- `POST /v1/reports` — بلاغات المستخدمين تبقى **Pending** ولا تصبح مؤشرات إلا بعد تحقق إداري بشري
- واجهة إدارة (`/admin`) بمفتاح API — إحصائيات، اعتماد/رفض البلاغات، إدارة النطاقات والحزم
- `POST /v1/analyze/sms|url` — مرآة استشارية اختيارية (المحرك على الجهاز هو الأساسي)

## 📲 تثبيت التطبيق على هاتفك (بدون Play Store)
1. من صفحة [GitHub Releases](https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD/releases) حمّل ملف **`becetti-mobile-guard-vX.Y.Z.apk`** (ملف واحد فقط في كل إصدار — موقّع وجاهز للتثبيت).
2. افتح الملف من التنزيلات واضغط «تثبيت». إذا طلب الهاتف السماح بالتثبيت من المتصفح: اسمح مرة واحدة.
3. إذا ظهر حوار **«App blocked to protect your device»** من Google Play Protect (بدون زر Install anyway): هذا حجب من Google لأن التطبيق يستخدم خدمة وصول (لحارس الحقن، اختيارية وتعمل فقط عند تفعيلها) وبتوقيع جديد. الحل: أوقف الفحص مؤقتاً — متجر Play ← صورتك الشخصية ← Play Protect ← ⚙️ ← أوقف «Scan apps with Play Protect» — ثم ثبّت التطبيق وأعد تشغيل الفحص بعدها. (الحل الدائم: النشر عبر Play Store حيث لا يحجب Play Protect التثبيت.)
4. يتطلب **Android 5.0 فأعلى**. التحديثات القادمة تثبت فوق النسخة الحالية مباشرة (نفس مفتاح التوقيع).
   - ⚠️ نسختا v1.0.0 وv1.0.1 التجريبيتان (debug/unsigned) قد تتعارضان مع هذه النسخة: احذف أي نسخة سابقة نهائياً قبل التثبيت.

## البناء والتشغيل

### Android (Android Studio)
1. افتح مجلد `android/` في Android Studio (Hedgehog أو أحدث) — سيتولى مزامنة Gradle.
   > ملاحظة: لا يحتوي المستودع على `gradle-wrapper.jar`؛ استخدم Terminal المدمج في Studio:
   > `gradle wrapper --gradle-version 8.9` (أو ثبت Gradle 8.9 محلياً) ثم `./gradlew assembleDebug`.
2. شغّل إما على جهاز حقيقي أو محاكي API 26+.
3. لتشغيل اختبارات المحركات: `./gradlew testDebugUnitTest`

> ⚠️ `QUERY_ALL_PACKAGES` مطلوب لفحص التطبيقات — يجب التصريح به في Play Console عند النشر
> (راجع `docs/ARCHITECTURE.md`).

### Backend
```bash
cd backend
pip install -r requirements-dev.txt
cp .env.example .env            # عدّل DATABASE_URL وADMIN_API_KEYS
uvicorn app.main:app --reload --port 8000
pytest                          # 7 اختبارات
```
Docker: `docker build -t becetti-guard-backend . && docker run -p 8000:8000 --env-file .env becetti-guard-backend`

## الأيقونة
الأيقونة الأصلية (`assets/branding/icon-source.png`، 1254×1254 من ملف المصمم في Drive)
مُعالجة إلى أيقونات لانشر بكل الكثافات + Adaptive Icon. لإعادة التوليد:
```bash
pip install Pillow && python3 tools/generate_icons.py
```

## التحقق المنجز
- ✅ اختبارات وحدة جديدة `NewEnginesTest` تغطي: بناء/تحليل حزم IPv4/IPv6 + التحقق من checksums، ترميز DNS وبناء ردود NXDOMAIN، قواعد الجدار (حظر النطاقات الفرعية + استثناء النطاقات الرسمية الإجباري)، محلل ARP وكشف التزوير، واستخراج روابط حارس الروابط.
- ✅ محركات الكشف (SMS عربي/دارجة/فرنسي، URL، تطبيقات) **تُرجمت بكوتِلن حقيقي وشُغّلت**:
  22 فحص سلوك — كلها ناجحة (احتيال BaridiMob الكلاسيكي = CRITICAL، رسالة بنكية شرعية
  تقول "لا تشارك رمزك" = SAFE/LOW، التطبيق الرسمي = آمن، المقلّد = CRITICAL…).
- ✅ اختبارات JUnit في `android/app/src/test` تُشغَّل عبر GitHub Actions (incl. AssistantEngine).
- ✅ اختبارات خادم pytest: **9/9 ناجحة** في CI.
- ✅ **GitHub Actions**: اختبارات + Lint + بناء Debug/Release APK — أخضر بالكامل؛ الإصدارات تُنشر تلقائياً من وسم `v*` إلى GitHub Releases.

## واجهة وفق المخطط المرجعي
- 🎨 إعادة تصميم كاملة بهوية الملصق المرجعي (كحلي غامق + سماوي متوهج + الدرع الشعار على كل الشاشات).
- 🌀 شاشة **فحص سريع** بحلقات متوهجة وتقدّم حقيقي من الفاحص مع إمكانية الإيقاف.
- 💳 شاشة **حماية Edahabia** مستقلة + شاشة BaridiMob فاتحة وفق المرجع.
- 🤖 **المساعد الأمني الذكي** على الجهاز: يوجِّه الرسائل/الروابط للمحركات الحقيقية ويجيب عن BaridiMob/Edahabia/OTP/Hijack.
- 🛠️ مدقق أذونات فاتح بعدّادات حقيقية، مركز دفاع لحظي بزر تفعيل واضح، تقارير قابلة للمشاركة.

## خارطة الطريق
1. التحقق من بصمة توقيع BaridiMob الرسمية وملء `OfficialRegistry` + اختبار على أجهزة حقيقية.
2. ربط خلاصات خارجية مرخصة (Google Safe Browsing / URLhaus / PhishTank) كمهام خلفية في الخادم.
3. طبقة ML للنصوص العربية/الدارجة (تكمل القواعد الحتمية).
4. ~~VPN/DNS محلي اختياري~~ ✅ أُنجز (جدار VPN محلي كامل على الجهاز) — يتبقى إعلان Play VPN عند النشر.
5. اختبارات توافق/بطارية/إيجابيات كاذبة موسعة، ثم إصدار Play.

## 📜 الترخيص
MIT — راجع [`LICENSE`](LICENSE). © 2026 Ahmed Becetti.

📐 التفاصيل المعمارية وقائمة امتثال Play: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---
**BECETTI MOBILE GUARD — Detect • Prevent • Contain • Protect**
Developed by Ahmed Becetti 🇩🇿
