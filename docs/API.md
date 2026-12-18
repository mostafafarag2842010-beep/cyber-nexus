# مرجع API

Base URL: `https://<host>/api/v1`
المصادقة: `Authorization: Bearer <JWT>` أو `X-API-Key: cnx_xxxxx.yyyy`
الوثائق التفاعلية: `/api/v1/docs` (Swagger) و `/api/v1/redoc`.

---

## المصادقة

| الطريقة | المسار | الوصف |
|---|---|---|
| POST | `/auth/login` | `{username,password,otp?}` → access+refresh |
| POST | `/auth/refresh` | `{refresh_token}` → زوج جديد |
| GET | `/auth/me` | الملف الحالي |
| POST | `/auth/change-password` | يتطلب كلمة المرور الحالية |
| POST | `/auth/mfa/setup` | يُرجع secret + QR (data URI) |
| POST | `/auth/mfa/enable` | `{code}` لتفعيل TOTP |
| POST | `/auth/mfa/disable` | `{code}` — ممنوع لأدوار admin/manager |
| GET/POST | `/auth/api-keys` | إدارة مفاتيح API (يُعرض المفتاح مرة واحدة) |
| DELETE | `/auth/api-keys/{id}` | إلغاء |

```bash
TOKEN=$(curl -s -X POST https://nexus.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"Str0ng!Passw0rd"}' | jq -r .access_token)
```

---

## المستأجرون

| الطريقة | المسار | الدور |
|---|---|---|
| GET/POST | `/clients` | manager+ للإنشاء |
| PATCH | `/clients/{id}` | manager+ |
| POST | `/clients/{id}/authorize` | manager+ — `{doc_ref}` |
| GET/POST | `/projects` | manager+ للإنشاء |
| GET | `/projects/{id}` | عضو/محلل+ |
| POST | `/projects/{id}/submit` | analyst+ |
| POST | `/projects/{id}/approve` | manager+ (يتطلب تفويض عميل) |
| GET | `/projects/{id}/stats` | عضو |
| GET/POST | `/projects/{id}/members` | manager+ |
| GET/POST | `/projects/{id}/assets` | analyst+ للإنشاء |
| PATCH/DELETE | `/assets/{id}` | analyst+/manager+ |
| POST | `/scope/check` | أي مستخدم — فحص النطاق قبل التشغيل |

```bash
curl -X POST $API/scope/check -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"project_id":"<id>","target":"app.example.com"}'
# {"allowed":true,"reason":"الهدف داخل النطاق المصرّح به","normalized_target":"app.example.com","asset_id":"..."}
```

---

## الفحص

| الطريقة | المسار | الوصف |
|---|---|---|
| GET | `/modules` | الوحدات المتاحة |
| POST | `/scans` | إنشاء مهمة (202) |
| GET | `/scans` | قائمة (filters: project_id/status/module) |
| GET | `/scans/{id}` | تفاصيل + نتيجة + scope_snapshot |
| POST | `/scans/{id}/cancel` | إلغاء |
| GET | `/scans/{id}/findings` | نتائج المهمة |
| GET | `/findings` | بحث (project/severity/status/module/q) |
| GET/PATCH | `/findings/{id}` | تحديث الحالة/المسؤول |
| POST | `/findings/{id}/retest` | مهمة إعادة فحص |
| GET | `/findings/summary?project_id=` | تجميع |

**أنواع المهام**

```jsonc
// شبكة
{"project_id":"..","module":"network","target":"app.example.com",
 "params":{"ports":"22,80,443,1-1024","engine":"auto"}}

// ويب / API
{"project_id":"..","module":"web","target":"https://app.example.com",
 "params":{"api_endpoints":["/api/users"],"active":false,"jwt_token":"eyJ.."}}

// تحليل محتوى (جدار ناري / اتصالات / واي فاي)
{"module":"firewall","params":{"ruleset":"*filter\n:INPUT ACCEPT..."}}
{"module":"connections","params":{"table":"ESTAB 0 0 10.0.0.5:5100 1.2.3.4:4444"}}
{"module":"wifi","params":{"survey":"ssid,encryption,wps\nCafe,OPEN,no"}}
```

---

## أندرويد

| الطريقة | المسار | الوصف |
|---|---|---|
| GET | `/android/devices?refresh=true` | قراءة أجهزة ADB |
| POST | `/android/devices/register` | `{serial, project_id, authorized:true, model}` |
| POST | `/android/devices/{serial}/assess` | مهمة تقييم |
| POST | `/android/apk` | multipart: `file`, `project_id` |
| GET | `/android/apk?project_id=` | قائمة التحليلات |

---

## DFIR / البرمجيات الخبيثة

| الطريقة | المسار |
|---|---|
| GET/POST | `/cases` |
| GET | `/cases/{id}` |
| POST | `/cases/{id}/evidence` (multipart: file, notes) |
| GET | `/cases/{id}/evidence` |
| GET | `/cases/{id}/timeline` |
| POST | `/evidence/{id}/custody` `{action,note}` |
| GET | `/evidence/{id}/download` |
| POST | `/malware/samples` (multipart: file, project_id) |
| GET | `/malware/samples?project_id=` |

---

## الأدوات والتقارير

| الطريقة | المسار | الوصف |
|---|---|---|
| POST | `/tools/test-data` | `{dataset,count,seed,locale,formats}` |
| GET | `/tools/test-data/{id}/download?fmt=json` | تنزيل |
| POST | `/reports` | `{project_id,title,report_type,formats[]}` |
| GET | `/reports?project_id=` | قائمة |
| GET | `/reports/{id}/download/{fmt}` | pdf/html/csv/json |
| GET | `/vuln-intel?q=` | بحث CVE |
| GET | `/vuln-intel/{cve}?live=true` | إثراء NVD |
| GET | `/dashboard/overview` | مؤشرات لوحة التحكم |
| GET | `/audit` | سجل التدقيق (manager+) |
| GET | `/info` | قدرات المنصة |

---

## الأخطاء

| الرمز | المعنى |
|---|---|
| 400 | إدخال غير صالح / محتوى ناقص |
| 401 | غير مصادق أو رمز منتهٍ |
| 403 | صلاحية غير كافية **أو هدف خارج النطاق** |
| 404 | غير موجود |
| 409 | تعارض حالة (مشروع غير معتمد، تكرار رمز) |
| 413 | ملف أكبر من الحد |
| 423 | حساب مقفل مؤقتاً |
| 429 | تجاوز حد الطلبات |

```json
{"detail":"خارج النطاق المصرّح به: الهدف غير مسجّل ضمن أصول المشروع",
 "reason":"الهدف غير مسجّل ضمن أصول المشروع","target":"8.8.8.8"}
```
