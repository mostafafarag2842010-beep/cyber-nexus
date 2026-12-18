# CYBER NEXUS ENTERPRISE

**منصة أمن سيبراني مؤسسية متكاملة** — تقييم اختراق مقيّد بالنطاق، أمن أندرويد، تحليل جنائي رقمي، تحليل برمجيات خبيثة، إدارة ثغرات، وإصدار تقارير مهنية.
**Enterprise cybersecurity & penetration-testing platform** — scope-enforced pentesting, Android security, digital forensics, malware triage, vulnerability management and professional reporting.

> ⚠️ **للاستخدام المصرّح به فقط.** لا تُشغّل أي فحص على أصل لا تملكه أو لا تملك تفويضاً موثّقاً باختباره. المنصة تمنع تقنياً أي فحص خارج نطاق مسجّل ومصرّح به.

---

## 1. ما هو موجود فعلياً (وما لا يوجد)

هذه ليست محاكاة واجهة. كل ما يلي مبني ويمرّ باختبارات آلية (`pytest`: 54 اختباراً):

| الوحدة | ما تفعله فعلياً | المحرك |
|---|---|---|
| **Enterprise Dashboard** | مؤشرات، توزيع خطورة، اتجاه 14 يوماً، تنبيهات فورية، استخدام الوحدات | FastAPI + SQL |
| **Penetration Testing** | اكتشاف مضيفين، مسح منافذ TCP، بصمات خدمات/بانرات، TLS، تحليل DNS (A/AAAA/MX/NS/TXT/CAA/DMARC)، جدار حماية، اتصالات مشبوهة، Wi-Fi | محرك Python أصلي + **Nmap** عند توفّره (`-sT -sV`) |
| **Android Assessment** | قراءة أجهزة ADB، تقييم إعدادات النظام (SELinux، التشفير، ADB، تصحيح، تحديثات)، تحليل APK ثابت (مانيفست، صلاحيات، مكوّنات مُصدَّرة، أسرار، واجهات خطرة) | ADB + **apktool** + تحليل Smali |
| **Web & API Security** | ترويسات أمان، TLS/شهادة، كوكيز، CORS، أساليب HTTP، مسارات مكشوفة (.git/.env/actuator…)، مصادقة API بلا توكن، تحليل JWT، فحوصات نشطة آمنة | httpx + ssl |
| **Fake Data Generator** | توليد بيانات اصطناعية بنطاقات محجوزة رسمياً، تصدير JSON/CSV/SQL | مولّد حتمي (seed) |
| **Digital Forensics** | بصمات MD5/SHA1/SHA256/BLAKE2b، بيانات وصفية (ExifTool)، نصوص، إنتروبيا، خط زمني، سلسلة عهدة | تحليل ملفات أصلي + ExifTool |
| **Malware Analysis** | تحليل ثابت PE (أقسام/إنتروبيا/استيرادات)، كشف تعبئة، أنماط سلوكية، استخراج IOCs، حكم آلي | محلّل PE أصلي + أنماط |
| **Vulnerability Management** | قاعدة CVE دقيقة + مطابقة إصدارات + إثراء مباشر من **NVD 2.0**، CVSS/CWE، متابعة حالة وإعادة فحص | NVD API |
| **Company Management** | عملاء، مشاريع، فرق، أدوار، صلاحيات، سجل تدقيق كامل | RBAC + audit log |
| **Reporting** | تقارير PDF/HTML/CSV/JSON: ملخص تنفيذي، نطاق، أدلة، توصيات، حالة معالجة | Jinja2 + wkhtmltopdf |

**غير متضمّن (مقصود):** لا تنفيذ استغلال، لا تجاوز أقفال، لا تجسّس، لا استخراج بيانات مستخدمين، لا تشغيل عيّنات. المنصة للتحليل والقراءة والتدقيق.

---

## 2. البدء السريع (Docker — دقيقتان)

```bash
cp .env.example .env
# حرّر .env: كلمات مرور قوية + SECRET_KEY + ENCRYPTION_KEY + كلمة مرور المدير

docker compose up -d --build
docker compose logs -f backend     # انتظر "Application startup complete"
```

| الخدمة | العنوان |
|---|---|
| الواجهة | http://localhost:8080 |
| API + Swagger | http://localhost:8000/api/v1/docs |
| فحص الصحة | http://localhost:8000/api/v1/health |

سجّل الدخول بـ `admin` وكلمة المرور التي وضعتها في `BOOTSTRAP_ADMIN_PASSWORD`
(إن تركتها فارغة، تُولَّد كلمة عشوائية وتُكتب في `data/initial_admin.txt` داخل حاوية الخادم).

> أول تشغيل ينشئ المخطط، يزرع قاعدة CVE، وينشئ حساب المدير. بعد الدخول: **فعّل MFA فوراً** وغيّر كلمة المرور.

---

## 3. التشغيل المحلي للتطوير

```bash
# backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL="sqlite:///./cybernexus.db" DATA_DIR="./data" DEMO_MODE=true
export BOOTSTRAP_ADMIN_PASSWORD="Str0ng!Passw0rd"
uvicorn app.main:app --reload --port 8000

# frontend (نافذة ثانية)
cd frontend && npm install && npm run dev   # http://localhost:5173 مع proxy إلى 8000
```

`DEMO_MODE=true` ينشئ مستأجراً تجريبياً بأصول اختبار عامة فقط (`scanme.nmap.org`, `example.com`, `httpbin.org`) لتجربة سريعة.

---

## 4. نموذج الأمان (أهم قسم)

كل فحص يمرّ بخمس بوابات قبل أن يلمس أي هدف:

1. **المشروع معتمد** (`approved` / `active`) — لا فحص على مشروع مسودّة.
2. **العميل وقّع تفويضاً** — يُسجَّل مرجع المستند والوقت.
3. **الهدف مطابق لأصل مسجّل** — مطابقة IP/CIDR/نطاق/URL مع دعم النطاقات الفرعية.
4. **الأصل موسوم `authorized`** وله `authorization_ref`.
5. **الهدف ليس محظوراً بنيوياً** — loopback / link-local / metadata محظورة دائماً.

يُسجَّل كل رفض في سجل التدقيق مع السبب. لا يمكن تجاوز البوابة عبر واجهة أو API أو مفتاح API.

**مصفوفة الأدوار**

| الإجراء | admin | manager | analyst | pentester | client_viewer |
|---|---|---|---|---|---|
| إدارة المستخدمين | ✅ | ❌ | ❌ | ❌ | ❌ |
| العملاء/المشاريع/الاعتماد | ✅ | ✅ | قراءة | قراءة | قراءة |
| إضافة أصول | ✅ | ✅ | ✅ | ❌ | ❌ |
| تشغيل فحص | ✅ | ✅ | ✅ | ✅ | ❌ |
| تعديل نتيجة/إعادة فحص | ✅ | ✅ | ✅ | ✅ | ❌ |
| تقارير | ✅ | ✅ | ✅ | ❌ | ❌ |
| سجل التدقيق | ✅ | ✅ | ❌ | ❌ | ❌ |

التفاصيل الكاملة في [`docs/SECURITY.md`](docs/SECURITY.md).

---

## 5. هيكل المشروع

```
cybernexus/
├── backend/
│   ├── app/
│   │   ├── main.py            # نقطة الدخول، middleware، تركيب الراوترات
│   │   ├── models.py          # 22 جدولاً: عملاء/مشاريع/أصول/مهام/نتائج/أدلة/CVE…
│   │   ├── scope.py           # بوابة النطاق (القلب الأمني)
│   │   ├── security.py        # JWT، MFA/TOTP، RBAC، تشفير الحقول، تحديد المعدل
│   │   ├── runner.py          # تنفيذ المهام (Celery أو خيوط محلية)
│   │   ├── engines/           # network, websec, android, forensics, malware, vuln, fakedata
│   │   ├── routers/           # auth, org, scans, mobile, dfir, tooling
│   │   └── reporting/         # قالب التقرير + PDF/HTML/CSV/JSON
│   ├── tests/                 # 54 اختباراً (وحدات + API + بوابة النطاق)
│   └── Dockerfile
├── frontend/                  # React 18 + TypeScript + Vite + Tailwind (RTL)
├── docs/                      # INSTALL / ARCHITECTURE / API / SECURITY
├── scripts/                   # أدوات مساعدة (تحقق بصري، تهيئة)
└── docker-compose.yml         # postgres + redis + backend + worker + frontend
```

---

## 6. الأوامر

```bash
make test          # تشغيل كل الاختبارات
make up            # تشغيل المكدّس
make logs          # متابعة السجلات
make seed          # تهيئة المخطط وزرع CVE وإنشاء المدير
make backup        # نسخة احتياطية من قاعدة البيانات والملفات
```

---

## 7. الوثائق

- [`docs/INSTALL.md`](docs/INSTALL.md) — التثبيت الإنتاجي، TLS، النسخ الاحتياطي، الترقية، استكشاف الأخطاء
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — المعمارية، دورة حياة المهمة، مصفوفة المحركات
- [`docs/API.md`](docs/API.md) — كل نقاط النهاية مع أمثلة curl
- [`docs/SECURITY.md`](docs/SECURITY.md) — نموذج التهديد، الضوابط، قائمة تحصين الإنتاج

---

## 8. الحالة والتقييدات المعروفة

- الفحص الشبكي يحتاج **منفذ شبكة صادراً مفتوحاً** إلى الأهداف. في الشبكات المقيّدة يظهر «لا منافذ مفتوحة» — هذا قيد بيئة لا خطأ منطق.
- `nmap` اختياري: عند توفّره تُستخدم بصمات الخدمات، وإلا يعمل المحرك الأصلي (TCP connect).
- تحليل APK يحتاج `apktool` (مضمّن في صورة Docker). بدونه تُقرأ الحزمة الأساسية فقط.
- تقييم أجهزة أندرويد يحتاج `adb` ووصولاً فيزيائياً/شبكياً للجهاز + تصريح.
- إثراء NVD/VirusTotal اختياري ويتطلب مفاتيح API.
- ZAP/MobSF اختياريان: يُكتشفان من متغيّرات البيئة عند توفّرهما.

---

## 9. الترخيص والاستخدام

الاستخدام الداخلي المؤسسي. أنت المسؤول عن الحصول على تفويض مكتوب لكل هدف، وعن الالتزام بالقوانين المحلية.
