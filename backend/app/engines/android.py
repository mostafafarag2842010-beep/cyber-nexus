"""Android security assessment engine (ADB + APK static analysis).

Only devices that the operator has explicitly authorised (``adb devices`` shows
"device", never "unauthorized") are assessed. Nothing here bypasses a lock,
extracts user content, or installs anything silently.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Callable

from .base import Finding

Progress = Callable[[int, str], None] | None

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": ("critical", "قراءة الرسائل النصية القصيرة"),
    "android.permission.RECEIVE_SMS": ("high", "اعتراض الرسائل الواردة (OTP)"),
    "android.permission.SEND_SMS": ("high", "إرسال رسائل مدفوعة"),
    "android.permission.READ_CALL_LOG": ("high", "قراءة سجل المكالمات"),
    "android.permission.CALL_PHONE": ("medium", "إجراء مكالمات"),
    "android.permission.READ_CONTACTS": ("high", "قراءة جهات الاتصال"),
    "android.permission.WRITE_CONTACTS": ("medium", "تعديل جهات الاتصال"),
    "android.permission.RECORD_AUDIO": ("high", "تسجيل الصوت/الميكروفون"),
    "android.permission.CAMERA": ("high", "استخدام الكاميرا"),
    "android.permission.ACCESS_FINE_LOCATION": ("high", "موقع دقيق"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("critical", "تتبع الموقع في الخلفية"),
    "android.permission.READ_EXTERNAL_STORAGE": ("medium", "قراءة التخزين"),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("medium", "كتابة التخزين"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("critical", "وصول كامل لكل الملفات"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "الرسم فوق التطبيقات (Overlay/Phishing)"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "تثبيت تطبيقات أخرى"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("critical", "خدمة إمكانية الوصول (Banking trojan)"),
    "android.permission.BIND_DEVICE_ADMIN": ("critical", "مسؤول الجهاز"),
    "android.permission.PACKAGE_USAGE_STATS": ("medium", "إحصاءات استخدام التطبيقات"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "سرد كل التطبيقات المثبتة"),
    "android.permission.POST_NOTIFICATIONS": ("low", "عرض إشعارات"),
    "android.permission.READ_PHONE_STATE": ("medium", "حالة الهاتف وIMSI"),
    "android.permission.READ_PHONE_NUMBERS": ("medium", "رقم الهاتف"),
}

RISKY_SMALI = {
    "Ljava/lang/Runtime;->exec": ("critical", "تنفيذ أوامر نظام (Runtime.exec)"),
    "Ljava/lang/ProcessBuilder;->": ("high", "تشغيل عمليات خارجية"),
    "Ldalvik/system/DexClassLoader;->": ("critical", "تحميل كود ديناميكي (DexClassLoader)"),
    "Ldalvik/system/PathClassLoader;->": ("high", "تحميل كود ديناميكي"),
    "Landroid/webkit/WebView;->addJavascriptInterface": ("high", "جسر JS↔Native في WebView"),
    "Landroid/webkit/WebSettings;->setJavaScriptEnabled": ("medium", "تفعيل JavaScript في WebView"),
    "Ljava/lang/reflect/Method;->invoke": ("medium", "انعكاس (Reflection)"),
    "Ljavax/crypto/Cipher;->getInstance": ("low", "استخدام تشفير (راجع الوضع)"),
    "AES/ECB": ("high", "AES-ECB غير آمن"),
    "DES/": ("critical", "DES مكسور"),
    "Landroid/util/Log;->d": ("low", "تسجيل بيانات في Logcat"),
    "Ljava/net/HttpURLConnection": ("medium", "HTTP بلا TLS إجباري"),
    "setJavaScriptEnabled": ("medium", "WebView JS"),
    "getDeviceId": ("high", "قراءة معرّف الجهاز (IMEI)"),
    "getSubscriberId": ("high", "قراءة IMSI"),
}


def adb_path() -> str | None:
    return shutil.which("adb")


def list_devices() -> list[dict[str, Any]]:
    adb = adb_path()
    if not adb:
        return []
    try:
        out = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=20).stdout
    except (subprocess.SubprocessError, OSError):
        return []
    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or line.startswith("*"):
            continue
        parts = line.split()
        serial, state = parts[0], parts[1] if len(parts) > 1 else "unknown"
        attrs = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
        devices.append(
            {
                "serial": serial,
                "state": state,
                "model": attrs.get("model", "").replace("_", " "),
                "device": attrs.get("device", ""),
                "transport_id": attrs.get("transport_id", ""),
                "authorized": state == "device",
            }
        )
    return devices


def _adb(serial: str, *args: str, timeout: int = 20) -> str:
    adb = adb_path()
    if not adb:
        raise RuntimeError("adb غير متاح على هذا الخادم")
    proc = subprocess.run([adb, "-s", serial, *args], capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError(proc.stderr.strip()[:300] or "فشل أمر adb")
    return proc.stdout


def device_posture(serial: str) -> dict[str, Any]:
    props_raw = _adb(serial, "shell", "getprop", timeout=40)
    props: dict[str, str] = {}
    for line in props_raw.splitlines():
        m = re.match(r"\[(.+?)\]: \[(.*?)\]", line)
        if m:
            props[m.group(1)] = m.group(2)

    def safe(cmd: list[str], timeout: int = 20) -> str:
        try:
            return _adb(serial, *cmd, timeout=timeout).strip()
        except Exception:
            return ""

    adb_enabled = safe(["shell", "settings", "get", "global", "adb_enabled"])
    dev_options = safe(["shell", "settings", "get", "global", "development_settings_enabled"])
    selinux = safe(["shell", "getenforce"])
    encryption = safe(["shell", "getprop", "ro.crypto.state"])
    secure = props.get("ro.secure", "")
    debuggable = props.get("ro.debuggable", "")
    build_type = props.get("ro.build.type", "")
    patch = safe(["shell", "getprop", "ro.build.version.security_patch"])
    sdk = props.get("ro.build.version.sdk", "0")
    release = props.get("ro.build.version.release", "")
    model = props.get("ro.product.model", "")
    manufacturer = props.get("ro.product.manufacturer", "")

    lock = safe(["shell", "dumpsys", "device_policy"], timeout=30)
    screen_lock = "lock_screen" if "password" in lock.lower() or "mPasswordOwner" in lock else "unknown"
    keyguard = safe(["shell", "dumpsys", "window"], timeout=25)
    has_secure_lock = "mShowingLockscreen=true" in keyguard or "isStatusBarKeyguard=true" in keyguard

    unknown_sources = safe(["shell", "settings", "get", "secure", "install_non_market_apps"])
    accessibility = safe(["shell", "settings", "get", "secure", "enabled_accessibility_services"])
    adb_wifi = safe(["shell", "settings", "global", "adb_wifi_enabled"])

    findings: list[Finding] = []

    def add(title, sev, desc, evidence, rec, cvss=0.0, cwe="CWE-250"):
        findings.append(
            Finding(
                title=title, severity=sev, category="android-posture", description=desc,
                evidence=str(evidence)[:300], recommendation=rec, cvss_score=cvss, cwe_id=cwe,
            )
        )

    if adb_enabled == "1":
        add("ADB مفعّل", "high", "تصحيح USB مفعّل؛ أي جهاز موثوق يمكنه تنفيذ أوامر.",
            "adb_enabled=1", "عطّل ADB بعد الانتهاء من الاختبار (Developer options → USB debugging off).", 7.0, "CWE-489")
    if adb_wifi == "1":
        add("ADB عبر Wi-Fi مفعّل", "critical", "التصحيح اللاسلكي يفتح المنفذ 5555 على الشبكة.",
            "adb_wifi_enabled=1", "أوقف Wireless debugging؛ إن لزم، قيّده بشبكة معزولة وVPN.", 8.8, "CWE-306")
    if debuggable == "1":
        add("نظام debuggable", "critical", "بناء debuggable يسمح بتشغيل shell بصلاحيات مرتفعة وتفريغ الذاكرة.",
            "ro.debuggable=1", "استخدم بناء user/userdebug المعتمد فقط في الإنتاج.", 9.0, "CWE-489")
    if secure == "0":
        add("ro.secure=0", "critical", "adb shell يعمل كـ root افتراضياً.",
            "ro.secure=0", "أعد بناء النظام مع ro.secure=1.", 9.1, "CWE-269")
    if selinux.lower() == "permissive":
        add("SELinux في وضع Permissive", "high", "لا يتم فرض سياسات SELinux؛ يسهّل تصعيد الصلاحيات.",
            "getenforce=Permissive", "اضبط SELinux على Enforcing.", 7.8, "CWE-284")
    if encryption.lower() in ("unencrypted", "unsupported"):
        add("التشفير غير مفعّل", "critical", "بيانات الجهاز غير مشفّرة عند التخزين.",
            f"ro.crypto.state={encryption}", "فعّل تشفير التخزين (File-Based Encryption).", 8.2, "CWE-311")
    if update_sdk := int(sdk or 0):
        if update_sdk < 29:
            add("إصدار Android قديم", "high", f"SDK {update_sdk} ({release}) لم يعد مدعوماً أمنياً.",
                f"sdk={sdk}", "حدّث النظام أو استبدل الجهاز؛ ضمّه لخطة EOL.", 7.5, "CWE-1104")
        elif update_sdk < 31:
            add("إصدار Android قديم نسبياً", "medium", f"SDK {update_sdk} ({release}) أقل من المستوى الموصى به.",
                f"sdk={sdk}", "راقب تحديثات الأمان الشهرية.", 5.3, "CWE-1104")
    if not patch:
        add("مستوى تصحيح أمان غير معروف", "medium", "تعذّر قراءة ro.build.version.security_patch.",
            "security_patch=<empty>", "تحقق من قناة التحديثات واضبط MDM لتقرير المستوى.", 5.0, "CWE-1104")
    if not has_secure_lock and screen_lock == "unknown":
        add("قفل شاشة غير مؤكد", "medium", "لم يمكن تأكيد وجود PIN/كلمة مرور/نمط على الجهاز.",
            keyguard[:120], "ألزم أجهزة الشركة بقفل شاشة قوي عبر MDM.", 5.6, "CWE-521")
    if unknown_sources == "1":
        add("تثبيت من مصادر غير معروفة مسموح", "high", "يمكن تثبيت APK من خارج المتجر الرسمي.",
            "install_non_market_apps=1", "عطّل التثبيت الجانبي عبر MDM.", 7.3, "CWE-829")
    if accessibility and "com." in accessibility:
        services = [s for s in accessibility.split(":") if s]
        add("خدمات إمكانية وصول مفعّلة", "medium" if len(services) <= 1 else "high",
            f"{len(services)} خدمة إمكانية وصول مفعّلة — الناقل المفضل لأحصنة الخدمات المصرفية.",
            accessibility[:250], "راجع كل خدمة وأزل غير المعتمد من الشركة.", 6.5, "CWE-269")
    if props.get("ro.boot.veritymode", "enforcing").lower() == "disabled":
        add("dm-verity معطّل", "high", "لا تحقق من سلامة نظام الملفات؛ يسمح بتعديل النظام.",
            "ro.boot.veritymode=disabled", "أعد تفعيل verified boot.", 7.4, "CWE-345")
    if props.get("ro.boot.flash.locked", "1") == "0":
        add("Bootloader مفتوح", "high", "يمكن تفليش صور نظام معدّلة.",
            "ro.boot.flash.locked=0", "اقفل bootloader على أجهزة الشركة.", 7.2, "CWE-345")

    score = min(100.0, sum({"critical": 22, "high": 14, "medium": 7, "low": 2, "info": 0}[f.severity] for f in findings))

    return {
        "serial": serial,
        "model": model,
        "manufacturer": manufacturer,
        "android_version": release,
        "sdk_level": int(sdk or 0),
        "security_patch": patch,
        "build_type": build_type,
        "selinux": selinux,
        "encryption": encryption,
        "adb_enabled": adb_enabled == "1",
        "developer_options": dev_options == "1",
        "props": {k: v for k, v in props.items() if k.startswith(("ro.build", "ro.product", "ro.secure", "ro.debuggable", "ro.crypto", "ro.boot"))},
        "risk_score": round(score, 1),
        "findings": [f.to_dict() for f in findings],
    }


def _entropy(data: bytes) -> float:
    import math

    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq if c)


def analyze_apk(path: str, progress: Progress = None) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise RuntimeError("ملف APK غير موجود")
    sha256 = __import__("hashlib").sha256(p.read_bytes()).hexdigest()
    size = p.stat().st_size
    findings: list[Finding] = []
    report: dict[str, Any] = {
        "filename": p.name, "sha256": sha256, "size": size,
        "permissions": [], "dangerous_permissions": [], "exported_components": [],
        "risky_apis": [], "urls": [], "signing": {},
    }

    if progress:
        progress(20, "فك حزمة APK وتحليل المانيفست")
    decoded = Path(tempfile.mkdtemp(prefix="cnx-apk-")) / "decoded"
    manifest_text = ""
    apktool = shutil.which("apktool")
    if apktool:
        proc = subprocess.run(
            [apktool, "d", "-f", "-s", "-o", str(decoded), str(p)],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            report["apktool_error"] = proc.stderr[-400:]
    manifest_path = decoded / "AndroidManifest.xml"
    if manifest_path.exists():
        manifest_text = manifest_path.read_text(encoding="utf-8", errors="replace")
    else:
        # fallback: binary manifest detection via zip entry presence
        try:
            with zipfile.ZipFile(p) as zf:
                names = zf.namelist()
        except zipfile.BadZipFile as exc:
            raise RuntimeError("الملف ليس حزمة APK صالحة") from exc
        report["entries"] = len(names)
        if "AndroidManifest.xml" not in names:
            raise RuntimeError("الملف ليس APK صالحاً (لا يوجد AndroidManifest.xml)")

    package = re.search(r'package="([^"]+)"', manifest_text)
    report["package_name"] = package.group(1) if package else ""
    vname = re.search(r'android:versionName="([^"]+)"', manifest_text)
    report["version_name"] = vname.group(1) if vname else ""
    minsdk = re.search(r'android:minSdkVersion="(\d+)"', manifest_text)
    targetsdk = re.search(r'android:targetSdkVersion="(\d+)"', manifest_text)
    report["min_sdk"] = int(minsdk.group(1)) if minsdk else 0
    report["target_sdk"] = int(targetsdk.group(1)) if targetsdk else 0

    perms = sorted(set(re.findall(r'<uses-permission[^>]*android:name="([^"]+)"', manifest_text)))
    report["permissions"] = perms
    for perm in perms:
        if perm in DANGEROUS_PERMISSIONS:
            sev, label = DANGEROUS_PERMISSIONS[perm]
            report["dangerous_permissions"].append({"permission": perm, "severity": sev, "label": label})
            findings.append(
                Finding(
                    title=f"صلاحية خطرة: {perm.split('.')[-1]}",
                    severity=sev, category="android-permission",
                    description=f"يمنح التطبيق قدرة على: {label}.",
                    evidence=perm,
                    recommendation="راجع الحاجة الفعلية للصلاحية وطبّق مبدأ أقل صلاحية.",
                    cvss_score={"critical": 8.0, "high": 6.5, "medium": 4.5, "low": 2.0}[sev],
                    cwe_id="CWE-250",
                )
            )

    if 'android:debuggable="true"' in manifest_text:
        findings.append(Finding(title="التطبيق قابل للتصحيح (debuggable)", severity="high", category="android-config",
                                description="يمكن ربط debugger واستخراج البيانات/التلاعب بالتنفيذ.",
                                recommendation="اجعل debuggable=false في الإصدار الإنتاجي.",
                                cvss_score=7.4, cwe_id="CWE-489"))
    if 'android:allowBackup="true"' in manifest_text:
        findings.append(Finding(title="allowBackup=true", severity="medium", category="android-config",
                                description="يمكن سحب بيانات التطبيق عبر adb backup على أجهزة قديمة.",
                                recommendation="اضبط allowBackup=false أو قيّد النسخ الاحتياطي.",
                                cvss_score=5.0, cwe_id="CWE-312"))
    if 'android:usesCleartextTraffic="true"' in manifest_text:
        findings.append(Finding(title="السماح بحركة نصية (Cleartext)", severity="high", category="android-network",
                                description="التطبيق يسمح بHTTP غير مشفّر.",
                                recommendation="اضبط usesCleartextTraffic=false واستخدم network security config.",
                                cvss_score=7.4, cwe_id="CWE-319"))
    if 'android:exported="true"' in manifest_text:
        exported = re.findall(r'<(?:\w+\.)?(\w+)[^>]*android:exported="true"[^>]*android:name="([^"]+)"', manifest_text)
        for comp_type, name in exported[:20]:
            report["exported_components"].append({"type": comp_type, "name": name})
        if exported:
            findings.append(
                Finding(
                    title=f"{len(exported)} مكوّن مُصدَّر (exported)",
                    severity="medium", category="android-config",
                    description="مكونات قابلة للاستدعاء من تطبيقات أخرى — سطح هجوم IPC.",
                    evidence=json.dumps(report["exported_components"][:6], ensure_ascii=False),
                    recommendation="اضبط exported=false حيث لا حاجة، واحمِ المكونات بصلاحيات مخصصة.",
                    cvss_score=5.9, cwe_id="CWE-926",
                )
            )

    if progress:
        progress(55, "تحليل الكود (smali) والواجهات الخطرة")
    risky: list[dict[str, str]] = []
    for smali in list(decoded.rglob("*.smali"))[:4000]:
        try:
            text = smali.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for token, (sev, label) in RISKY_SMALI.items():
            if token in text:
                risky.append({"api": token, "label": label, "severity": sev, "file": str(smali.relative_to(decoded))[:120]})
    seen = set()
    unique_risky = []
    for r in risky:
        if r["api"] in seen:
            continue
        seen.add(r["api"])
        unique_risky.append(r)
    report["risky_apis"] = unique_risky
    for r in unique_risky:
        if r["severity"] in ("critical", "high"):
            findings.append(
                Finding(
                    title=f"واجهة خطرة: {r['label']}",
                    severity=r["severity"], category="android-code",
                    description=f"استخدام {r['api']} داخل {r['file']}.",
                    evidence=r["api"],
                    recommendation="راجع الاستخدام وأزل ما لا يلزم، وثبّت TLS pinning عند الاتصال.",
                    cvss_score=7.0 if r["severity"] == "critical" else 6.0,
                    cwe_id="CWE-749",
                )
            )

    # cleartext endpoints and hardcoded secrets
    urls = set()
    for pattern in (r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,120}",):
        for smali in list(decoded.rglob("*.smali"))[:1500]:
            try:
                urls.update(re.findall(pattern, smali.read_text(encoding="utf-8", errors="replace")[:200000]))
            except OSError:
                continue
    report["urls"] = sorted(urls)[:60]
    cleartext = [u for u in urls if u.startswith("http://") and "schemas.android.com" not in u and "apache.org" not in u]
    if cleartext:
        findings.append(
            Finding(title=f"عناوين HTTP غير مشفرة داخل التطبيق ({len(cleartext)})", severity="high",
                    category="android-network", description="اتصالات نصية صريحة قد تُعترض.",
                    evidence="\n".join(cleartext[:5]), recommendation="استخدم HTTPS فقط مع TLS pinning.",
                    cvss_score=7.4, cwe_id="CWE-319")
        )

    secret_hits = []
    secret_patterns = {
        "aws_key": r"AKIA[0-9A-Z]{16}",
        "google_api": r"AIza[0-9A-Za-z_\-]{35}",
        "private_key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
        "firebase": r"https://[a-z0-9-]+\.firebaseio\.com",
        "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
    }
    for smali in list(decoded.rglob("*.smali"))[:2500]:
        try:
            text = smali.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for label, pat in secret_patterns.items():
            for m in re.findall(pat, text)[:2]:
                secret_hits.append({"type": label, "value": m[:80], "file": str(smali.relative_to(decoded))[:100]})
                break
    if secret_hits:
        report["secrets"] = secret_hits[:20]
        findings.append(
            Finding(title=f"أسرار مضمّنة في التطبيق ({len(secret_hits)})", severity="critical", category="android-secrets",
                    description="مفاتيح/رموز مضمّنة يمكن استخراجها من APK.",
                    evidence=json.dumps(secret_hits[:4], ensure_ascii=False)[:600],
                    recommendation="أزل الأسرار من الكود، استخدم backend وسيط، وأعد تدوير المفاتيح المسرّبة.",
                    cvss_score=9.1, cwe_id="CWE-798")
        )

    # signing information
    if progress:
        progress(80, "التحقق من التوقيع")
    try:
        with zipfile.ZipFile(p) as zf:
            certs = [n for n in zf.namelist() if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
            report["signing"] = {"certificates": certs, "v1_signed": bool(certs),
                                 "v2_signed": "APK Signing Block" if any(n.startswith("META-INF/") for n in certs) else "unknown"}
    except zipfile.BadZipFile as exc:
        raise RuntimeError("ملف APK تالف") from exc

    if progress:
        progress(100, "اكتمل تحليل APK")
    score = min(100.0, sum({"critical": 18, "high": 11, "medium": 5, "low": 1.5, "info": 0}[f.severity] for f in findings))
    report["risk_score"] = round(score, 1)
    report["findings"] = [f.to_dict() for f in findings]
    report["findings_count"] = len(findings)
    report["apk_entropy"] = round(_entropy(p.read_bytes()[:4_000_000]), 2)
    return report


LOG_SIGNATURES = [
    ("root", r"\b(su|magisk|supersu|superuser|busybox)\b", "high", "مؤشرات صلاحيات جذر (root)"),
    ("root", r"avc:\s+denied", "medium", "رفض SELinux — محاولة وصول غير مسموح"),
    ("adb", r"adbd|adb_enabled=1|wireless debugging", "high", "خدمة ADB نشطة"),
    ("injection", r"DexClassLoader|PathClassLoader|Runtime;->exec|java\.lang\.Runtime\.exec", "critical", "تحميل/تنفيذ كود ديناميكي"),
    ("accessibility", r"AccessibilityManagerService.*com\.|BIND_ACCESSIBILITY_SERVICE", "high", "استخدام خدمة إمكانية الوصول"),
    ("overlay", r"SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY", "high", "رسم فوق التطبيقات (Overlay)"),
    ("unlock", r"Failed unlock attempt|Keyguard.*failed|too many attempts", "medium", "محاولات فتح قفل فاشلة"),
    ("sms", r"SmsReceiver|SMS_RECEIVED|abortBroadcast|content://sms", "high", "اعتراض/قراءة الرسائل"),
    ("crash", r"FATAL EXCEPTION", "low", "انهيار تطبيق (FATAL EXCEPTION)"),
    ("crypto", r"javax\.crypto|Cipher\.getInstance", "low", "استخدام تشفير (قد يكون مشروعاً)"),
    ("network", r"http://(?!localhost|127\.0\.0\.1)", "medium", "حركة HTTP غير مشفّرة"),
]

LOG_IOC = {
    "url": r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}",
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "package": r"\b[a-z][a-z0-9_]{2,}(?:\.[a-z0-9_]{2,}){2,}\b",
}


def analyze_logcat(text: str) -> dict[str, Any]:
    """Parse an Android logcat dump for compromise indicators."""
    findings: list[Finding] = []
    lines = text.splitlines()
    counts: dict[str, int] = {}
    for signature, pattern, severity, label in LOG_SIGNATURES:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if not matches:
            continue
        counts[label] = len(matches)
        sample = [ln.strip()[:220] for ln in lines if re.search(pattern, ln, re.IGNORECASE)][:3]
        findings.append(
            Finding(
                title=f"تحليل السجلات: {label}",
                severity=severity,
                category="android-logs",
                description=f"وُجدت {len(matches)} مطابقة في السجلات.",
                evidence="\n".join(sample),
                recommendation=RECOMMENDATIONS.get(signature, "راجع السياق واربطه ببصمة التطبيق المسؤول."),
                cvss_score={"critical": 8.5, "high": 7.0, "medium": 5.0, "low": 2.5}.get(severity, 0),
                cwe_id="CWE-506",
            )
        )

    iocs: dict[str, list[str]] = {}
    for name, pattern in LOG_IOC.items():
        found = sorted(set(re.findall(pattern, text, re.IGNORECASE)))
        if name == "ipv4":
            found = [ip for ip in found if not ip.startswith(("0.", "127.", "255."))][:40]
        if name == "package":
            found = [pkg for pkg in found if not pkg.startswith(("android.", "com.android.", "java.", "kotlin."))][:40]
        if found:
            iocs[name] = found[:50]

    fatals = text.count("FATAL EXCEPTION")
    if fatals >= 3:
        findings.append(
            Finding(
                title="انهيارات متكررة (Crash loop)",
                severity="medium",
                category="android-logs",
                description=f"{fatals} انهيارات مسجّلة — قد تدل على تطبيق خبيث أو تلاعب بالنظام.",
                evidence=f"FATAL EXCEPTION × {fatals}",
                recommendation="حدّد الحزمة المتسببة وأعد تثبيت/تحديث التطبيق، ثم راقب الاستقرار.",
                cvss_score=4.5,
                cwe_id="CWE-754",
            )
        )

    score = min(100.0, sum({"critical": 30, "high": 18, "medium": 9, "low": 3}.get(f.severity, 0) for f in findings))
    return {
        "lines": len(lines),
        "signatures": counts,
        "iocs": iocs,
        "risk_score": round(score, 1),
        "findings": [f.to_dict() for f in findings],
    }


RECOMMENDATIONS = {
    "root": "تحقّق من إزالة root/ unlock غير المصرّح؛ أعد بناء الجهاز إن كان ضمن أصول الشركة.",
    "adb": "أوقف تصحيح USB/Wireless debugging بعد الاختبار.",
    "injection": "احذف التطبيق المسؤول وافحصه ثابتاً؛ راجع مصدر التحديث.",
    "accessibility": "راجع خدمات إمكانية الوصول المفعّلة وأزل غير المعتمد.",
    "overlay": "امنع التطبيقات غير الموثوقة من الرسم فوق التطبيقات.",
    "unlock": "تحقّق من محاولات تخمين القفل، وطبّق سياسة قفل أقوى عبر MDM.",
    "sms": "افحص تطبيقات الرسائل وامنع صلاحيات SMS غير اللازمة.",
    "crash": "حدّث/أعد تثبيت الحزمة المتسببة.",
    "crypto": "تحقّق من libcrypto المستخدمة ومن إدارة المفاتيح.",
    "network": "ألزم التطبيق بـ Network Security Config يمنع Cleartext.",
}
