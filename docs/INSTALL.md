# دليل التثبيت الإنتاجي

## 1. المتطلبات

| العنصر | الحد الأدنى | الموصى به |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU |
| RAM | 4 GB | 8 GB |
| Disk | 20 GB | 100 GB SSD (أدلة/عيّنات) |
| OS | Ubuntu 22.04+ / Debian 12+ | Ubuntu 24.04 LTS |
| Docker | 24+ مع compose plugin | 27+ |
| الشبكة | منفذ صادر مفتوح نحو الأهداف | + نطاق وTLS |

> **مهم:** الفحص الشبكي يتطلب خروج TCP/UDP حرّ من الخادم إلى الأهداف. إن كان الخادم خلف NAT مقيّد أو proxy يمنع
> الاتصالات المباشرة، ستنجح وحدات الويب/التحليل المحلي فقط. اختبر بـ `nc -vz <target> 443` من الخادم.

## 2. التحضير

```bash
sudo apt update && sudo apt install -y docker.io docker-compose-plugin git
sudo usermod -aG docker "$USER" && newgrp docker

git clone <repo> cybernexus && cd cybernexus
cp .env.example .env
```

حرّر `.env` وولّد الأسرار:

```bash
python3 -c "import secrets;print('SECRET_KEY='+secrets.token_urlsafe(64))"
python3 -c "from cryptography.fernet import Fernet;print('ENCRYPTION_KEY='+Fernet.generate_key().decode())"
```

- `POSTGRES_PASSWORD`: 24+ حرفاً عشوائياً.
- `BOOTSTRAP_ADMIN_PASSWORD`: 14+ حرفاً مع رمز ورقم.
- `CORS_ORIGINS`: عنوان الواجهة النهائي فقط (لا `*` في الإنتاج).
- `REQUIRE_SCOPE_APPROVAL=true` (افتراضي) — لا تُعطّله إلا في مختبر معزول تماماً.

## 3. الإقلاع

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f backend | tail -50
```

علامات النجاح:
- `GET /api/v1/health` → `{"status":"ok", ...}`
- `docker compose exec backend ls /data/initial_admin.txt` (إن لم تحدد كلمة مرور)

## 4. النشر خلف nginx/TLS

```nginx
server {
    listen 443 ssl http2;
    server_name nexus.example.com;

    ssl_certificate     /etc/letsencrypt/live/nexus.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nexus.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 300m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
server {
    listen 80;
    server_name nexus.example.com;
    return 301 https://$host$request_uri;
}
```

```bash
sudo certbot --nginx -d nexus.example.com
```

حدّث `.env`: `CORS_ORIGINS=https://nexus.example.com` ثم `docker compose up -d`.

## 5. النسخ الاحتياطي

```bash
# قاعدة البيانات
docker compose exec -T db pg_dump -U cybernexus cybernexus | gzip > backup-db-$(date +%F).sql.gz

# الملفات (أدلة، عيّنات، تقارير، مفاتيح)
docker run --rm -v cybernexus_app_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/backup-data-$(date +%F).tar.gz -C /data .

# الأسرار
cp .env backup-env-$(date +%F).bak && chmod 600 backup-env-*.bak
```

جدوِل نسخة يومية، واختبر الاستعادة شهرياً:

```bash
gunzip -c backup-db-2026-01-01.sql.gz | docker compose exec -T db psql -U cybernexus cybernexus
```

## 6. الترقية

```bash
git pull
docker compose build
docker compose up -d
docker compose logs -f backend
```

المخطط يُحدَّث تلقائياً عند الإقلاع (`create_all`). **قبل أي ترقية كبيرة** خُذ نسخة احتياطية.
لتغييرات مخطط معقّدة لاحقاً، أضف Alembic وأصدر ترحيلاً بدلاً من الاعتماد على `create_all`.

## 7. استكشاف الأخطاء

| العرض | السبب المحتمل | الحل |
|---|---|---|
| المهمة تبقى `queued` | العامل لا يعمل | `docker compose ps worker` ثم `logs worker` |
| `no open ports` دائماً | لا خروج شبكي | اختبر `nc -vz <target> 80` من الخادم؛ افتح المنفذ في الجدار/السحابة |
| `nmap fallback` في السجل | nmap غير موجود | مضمّن في الصورة؛ تحقّق `docker compose exec backend nmap --version` |
| PDF لا يُنشأ | wkhtmltopdf فشل | تحقق `docker compose exec backend which wkhtmltopdf`; يبقى HTML/CSV/JSON متاحاً |
| تحليل APK ناقص | apktool/JRE | `docker compose exec backend apktool --version` |
| تسجيل الدخول مرفوض | MFA مطلوب | أدخل رمز TOTP الحالي؛ أو أعد ضبط المدير من قاعدة البيانات بحذر |
| 429 من الواجهة | تحديد معدل | ارفع `RATE_LIMIT_PER_MINUTE` |

## 8. قائمة تحصين ما بعد التثبيت

- [ ] تغيير كلمة مرور المدير + تفعيل MFA
- [ ] `SECRET_KEY` و`ENCRYPTION_KEY` فريدان (لا تُعاد استخدامهما بين بيئتين)
- [ ] `CORS_ORIGINS` مقيّد بالنطاق الفعلي
- [ ] TLS + HSTS على الـ reverse proxy
- [ ] النسخ الاحتياطي مجدول ومُختبر
- [ ] حدود `MAX_UPLOAD_MB` مناسبة (افتراضي 256)
- [ ] مراجعة سجل التدقيق أسبوعياً
- [ ] تشغيل الحاويات بمستخدم غير جذري (مضبوط افتراضياً) دون `privileged`
- [ ] عزل شبكة العامل إن كان الفحص يستهدف شبكات داخلية حسّاسة
