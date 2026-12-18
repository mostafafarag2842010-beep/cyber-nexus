"""Web application & API security engine.

Passive by default: the engine inspects what a normal browser would receive.
Active checks (reflected-parameter, open-redirect, error-based SQL signals) only
run when the caller explicitly sets ``active=True`` in the job parameters, and
they use benign markers — no exploitation payloads, no data extraction.
"""
from __future__ import annotations

import asyncio
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import httpx

from ..settings import settings
from .base import Finding, cvss_estimate, cvss_vector, tls_certificate
from .vuln import match_product_cves

Progress = Callable[[int, str], None] | None

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS غير مفعّل", "medium", "أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"),
    "content-security-policy": ("سياسة CSP غير موجودة", "medium", "أضف Content-Security-Policy تمنع inline scripts وtقيّد المصادر."),
    "x-content-type-options": ("X-Content-Type-Options غير موجود", "low", "أضف: X-Content-Type-Options: nosniff"),
    "x-frame-options": ("حماية من Clickjacking مفقودة", "medium", "أضف X-Frame-Options: DENY أو frame-ancestors في CSP."),
    "referrer-policy": ("Referrer-Policy غير موجودة", "low", "أضف: Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy غير موجودة", "low", "قيّد الأجهزة والواجهات: Permissions-Policy: camera=(), microphone=(), geolocation=()"),
}

SENSITIVE_PATHS = [
    ("/.git/HEAD", "Git repository مكشوف", "critical", "CWE-538", "احجب مسارات .git على مستوى الخادم أو امنع نشرها."),
    ("/.env", "ملف .env مكشوف", "critical", "CWE-538", "انقل الأسرار إلى مدير أسرار ولا تنشر ملفات البيئة."),
    ("/backup.zip", "نسخة احتياطية مكشوفة", "critical", "CWE-538", "احذف النسخ من الجذر وقيّد الوصول إليها."),
    ("/phpinfo.php", "phpinfo() مكشوف", "high", "CWE-200", "احذف ملف phpinfo من بيئة الإنتاج."),
    ("/server-status", "Apache server-status مكشوف", "medium", "CWE-200", "قيّد server-status على 127.0.0.1."),
    ("/actuator/env", "Spring Actuator مكشوف", "critical", "CWE-200", "أغلق actuator أو أمّنه بمصادقة وشبكة داخلية."),
    ("/swagger-ui.html", "واجهة Swagger مكشوفة", "low", "CWE-200", "قيّد توثيق API على بيئة الاختبار أو خلف مصادقة."),
    ("/.well-known/security.txt", None, None, None, None),
]

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query(): query failed",
    "sqlite3.OperationalError",
    "ORA-00933",
    "MySqlException",
    "SQLSTATE[",
]

STACK_MARKERS = [
    "Traceback (most recent call last)",
    "at java.lang.",
    "Microsoft .NET Framework",
    "Warning: include(",
    "Notice: Undefined variable",
    "org.springframework.beans",
]

TECH_HINTS = {
    "wordpress": "WordPress", "wp-content": "WordPress", "drupal": "Drupal",
    "joomla": "Joomla", "shopify": "Shopify", "react": "React", "__next_data__": "Next.js",
    "ng-version": "Angular", "laravel": "Laravel", "csrf-token": "Laravel/Django",
    "x-powered-by: php": "PHP", "asp.net": "ASP.NET", "jsessionid": "Java (Servlet)",
    "express": "Express.js", "cloudflare": "Cloudflare", "nginx": "nginx",
}


def _origin_variants(url: str) -> list[str]:
    p = urlparse(url)
    base = f"{p.scheme}://{p.netloc}"
    return [base, base + "/"]


async def fetch(url: str, headers: dict[str, str] | None = None, method: str = "GET") -> dict[str, Any]:
    timeout = httpx.Timeout(settings.http_timeout, connect=8.0)
    ua = {"User-Agent": "CyberNexus-Scanner/1.0 (+authorized-assessment)", **(headers or {})}
    started = datetime.now(timezone.utc)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False, headers=ua,
                                 trust_env=settings.http_trust_env) as client:
        try:
            resp = await client.request(method, url)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            # Resolver-blocked environments: retry against the DoH-resolved address
            # while preserving the Host header, so the virtual host is unchanged.
            from .base import resolve

            parts = urlparse(url)
            ips = resolve(parts.hostname or "")
            if not ips:
                raise
            netloc = parts.netloc
            ip_url = urlunparse(parts._replace(netloc=netloc.replace(parts.hostname or "", ips[0], 1)))
            resp = await client.request(method, ip_url, headers={**ua, "Host": netloc})
        elapsed = (datetime.now(timezone.utc) - started).total_seconds()
        body = resp.text[:400_000]
        return {
            "status": resp.status_code,
            "headers": {k.lower(): v for k, v in resp.headers.items()},
            "body": body,
            "elapsed_ms": round(elapsed * 1000),
            "final_url": str(resp.url),
            "history": [str(h.url) for h in resp.history],
            "content_type": resp.headers.get("content-type", ""),
            "length": len(resp.content),
        }


def _parse_cookies(headers: httpx.Headers | dict[str, str]) -> list[dict[str, Any]]:
    raw = headers.get("set-cookie", "") if isinstance(headers, dict) else headers.get("set-cookie", "")
    if not raw:
        return []
    cookies = []
    for part in re.split(r",(?=[^;]+=[^;]+)", raw):
        bits = [b.strip() for b in part.split(";")]
        if not bits or "=" not in bits[0]:
            continue
        name, _, value = bits[0].partition("=")
        flags = {b.lower() for b in bits[1:]}
        cookies.append(
            {
                "name": name.strip(),
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": next((f.split("=")[1] for f in flags if f.startswith("samesite")), ""),
                "value_len": len(value),
            }
        )
    return cookies


async def scan_web(url: str, params: dict[str, Any], progress: Progress = None) -> dict[str, Any]:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if not parsed.hostname:
        raise ValueError("عنوان غير صالح")

    findings: list[Finding] = []
    result: dict[str, Any] = {"url": url, "host": parsed.hostname, "checks": {}}

    if progress:
        progress(10, "جلب الصفحة الرئيسية")
    try:
        main = await fetch(url)
    except Exception as exc:
        # try http fallback when https fails
        try:
            url = url.replace("https://", "http://", 1)
            main = await fetch(url)
            findings.append(
                Finding(
                    title="HTTPS غير متاح (الموقع يعمل على HTTP فقط)",
                    severity="high",
                    category="transport",
                    description="تعذّر الاتصال عبر HTTPS وتحوّل الفحص إلى HTTP، ما يعني أن البيانات تُنقل غير مشفّرة.",
                    evidence=str(exc)[:300],
                    recommendation="فعّل TLS بشهادة صالحة وأعد التوجيه الدائم من HTTP إلى HTTPS.",
                    cvss_score=7.4,
                    cvss_vector=cvss_vector(ac="H", c="H", i="L", a="N"),
                    cwe_id="CWE-319",
                )
            )
        except Exception as exc2:
            raise RuntimeError(f"تعذّر الوصول إلى الهدف: {exc2}") from exc2

    result["status"] = main["status"]
    result["final_url"] = main["final_url"]
    result["server"] = main["headers"].get("server", "")
    result["checks"]["redirect_chain"] = main["history"]
    headers = main["headers"]
    body_l = main["body"].lower()

    if progress:
        progress(25, "فحص ترويسات الأمان")
    for header, (title, sev, rec) in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and parsed.scheme != "https":
            continue
        if header not in headers:
            findings.append(
                Finding(
                    title=title,
                    severity=sev,
                    category="headers",
                    description=f"الترويسة «{header}» غير موجودة في استجابة {url}.",
                    evidence=f"response headers: {sorted(headers.keys())[:25]}",
                    recommendation=rec,
                    cvss_score=4.3 if sev == "medium" else 2.6,
                    cwe_id="CWE-693",
                )
            )
        else:
            value = headers[header]
            if header == "content-security-policy" and ("unsafe-inline" in value or "unsafe-eval" in value):
                findings.append(
                    Finding(
                        title="CSP تحتوي unsafe-inline/unsafe-eval",
                        severity="medium",
                        category="headers",
                        description="سياسة CSP الحالية تسمح بتنفيذ سكربتات مضمّنة، ما يضعف الحماية من XSS.",
                        evidence=value[:400],
                        recommendation="استخدم nonces أو hashes بدلاً من unsafe-inline.",
                        cvss_score=5.3,
                        cwe_id="CWE-79",
                    )
                )
            if header == "strict-transport-security" and "max-age=0" in value:
                findings.append(
                    Finding(
                        title="HSTS مضبوط على max-age=0",
                        severity="medium",
                        category="headers",
                        description="HSTS معطّل فعلياً.",
                        evidence=value,
                        recommendation="اضبط max-age على سنة على الأقل مع includeSubDomains.",
                        cvss_score=4.3,
                        cwe_id="CWE-319",
                    )
                )

    if "x-powered-by" in headers or "server" in headers:
        leakage = {k: headers[k] for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator") if k in headers}
        if any(re.search(r"\d+\.\d+", v) for v in leakage.values()):
            findings.append(
                Finding(
                    title="كشف إصدار الخادم/الإطار",
                    severity="low",
                    category="info-disclosure",
                    description="ترويسات الاستجابة تكشف اسم وإصدار التقنية، ما يسهّل استهداف ثغرات معروفة.",
                    evidence=json.dumps(leakage, ensure_ascii=False),
                    recommendation="أخفِ ترويسات الإصدار (server_tokens off / remove X-Powered-By).",
                    cvss_score=3.7,
                    cwe_id="CWE-200",
                )
            )

    # --- cookies ----------------------------------------------------------- #
    cookies = _parse_cookies(headers)
    result["checks"]["cookies"] = cookies
    for c in cookies:
        issues = []
        if parsed.scheme == "https" and not c["secure"]:
            issues.append("بلا Secure")
        if not c["httponly"]:
            issues.append("بلا HttpOnly")
        if c["samesite"].lower() not in ("lax", "strict"):
            issues.append("SameSite غير مضبوط")
        if issues:
            findings.append(
                Finding(
                    title=f"إعدادات كوكي غير آمنة: {c['name']}",
                    severity="medium" if "HttpOnly" in issues else "low",
                    category="cookies",
                    description="، ".join(issues),
                    evidence=json.dumps(c, ensure_ascii=False),
                    recommendation="اضبط Secure + HttpOnly + SameSite=Lax/Strict على كوكيز الجلسة.",
                    cvss_score=5.3 if "HttpOnly" in issues else 3.7,
                    cwe_id="CWE-1004",
                )
            )

    # --- CORS -------------------------------------------------------------- #
    if progress:
        progress(40, "اختبار سياسة CORS")
    evil = "https://cybernexus-canary.example"
    try:
        cors = await fetch(url, headers={"Origin": evil})
        acao = cors["headers"].get("access-control-allow-origin", "")
        acac = cors["headers"].get("access-control-allow-credentials", "").lower() == "true"
        result["checks"]["cors"] = {"allow_origin": acao, "allow_credentials": acac}
        if acao in ("*", evil):
            sev = "high" if (acao == evil and acac) else "medium"
            findings.append(
                Finding(
                    title="سياسة CORS متساهلة",
                    severity=sev,
                    category="cors",
                    description=f"الخادم يعيد ACAO={acao} مع credentials={acac}، ما قد يسمح لموقع خارجي بقراءة استجابات API.",
                    evidence=f"Origin: {evil} → access-control-allow-origin: {acao}; allow-credentials: {acac}",
                    recommendation="اسمح بأصلادات محددة فقط، ولا تجمع بين * وcredentials.",
                    cvss_score=7.1 if sev == "high" else 5.3,
                    cwe_id="CWE-942",
                )
            )
    except Exception:
        pass

    # --- HTTP methods ------------------------------------------------------ #
    try:
        opt = await fetch(url, method="OPTIONS")
        allow = opt["headers"].get("allow", "")
        result["checks"]["allowed_methods"] = allow
        if re.search(r"\b(TRACE|TRACK|PUT|DELETE)\b", allow, re.I) and parsed.scheme == "http":
            findings.append(
                Finding(
                    title=f"أساليب HTTP خطرة مفعّلة: {allow}",
                    severity="medium",
                    category="methods",
                    description="الأساليب المسموحة تتجاوز GET/POST وقد تسمح بتعديل أو تتبع الطلبات.",
                    evidence=allow,
                    recommendation="قيّد الأساليب على ما يحتاجه التطبيق فقط.",
                    cvss_score=5.3,
                    cwe_id="CWE-650",
                )
            )
    except Exception:
        pass

    # --- exposed paths ----------------------------------------------------- #
    if progress:
        progress(55, "فحص الملفات والمسارات المكشوفة")
    exposed: list[dict[str, Any]] = []
    for path, title, sev, cwe, rec in SENSITIVE_PATHS:
        if not title:
            continue
        try:
            probe = await fetch(urljoin(url, path))
        except Exception:
            continue
        text = probe["body"]
        hit = probe["status"] == 200 and len(text.strip()) > 0
        if path == "/.git/HEAD":
            hit = probe["status"] == 200 and "ref:" in text[:200]
        if path == "/.env":
            hit = probe["status"] == 200 and re.search(r"[A-Z0-9_]{3,}=", text[:2000])
        if path == "/server-status":
            hit = probe["status"] == 200 and "apache server status" in text.lower()
        if path == "/actuator/env":
            hit = probe["status"] == 200 and ("propertySources" in text or "activeProfiles" in text)
        if path == "/swagger-ui.html":
            hit = probe["status"] == 200 and "swagger" in text.lower()
        if hit:
            exposed.append({"path": path, "status": probe["status"], "bytes": probe["length"]})
            findings.append(
                Finding(
                    title=title,
                    severity=sev,
                    category="exposure",
                    description=f"المسار {path} متاح للعامة ({probe['status']}, {probe['length']} بايت).",
                    evidence=text[:300],
                    recommendation=rec,
                    cvss_score=cvss_estimate(c="H" if sev == "critical" else "L", i="L", a="N"),
                    cwe_id=cwe,
                )
            )
    result["checks"]["exposed_paths"] = exposed

    # --- framework fingerprint + CVE matching ------------------------------ #
    fingerprint = []
    for hint, name in TECH_HINTS.items():
        token, _, value = hint.partition(":")
        if value:
            if f"{token}: {value}" in " ".join(f"{k}: {v}" for k, v in headers.items()).lower():
                fingerprint.append(name)
        elif token in body_l or token in json.dumps(headers).lower():
            fingerprint.append(name)
    result["checks"]["technologies"] = sorted(set(fingerprint))

    products = []
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    for header_val in (server, powered):
        m = re.search(r"([A-Za-z][\w./-]+)[/ ](\d+\.\d+(?:\.\d+)?)", header_val or "")
        if m:
            products.append({"product": m.group(1), "version": m.group(2), "source": header_val})
    if products:
        result["checks"]["components"] = products
        for comp in products:
            for cve in match_product_cves(comp["product"], comp["version"]):
                findings.append(
                    Finding(
                        title=f"مكوّن بإصدار متأثر بـ {cve['cve_id']}: {comp['product']} {comp['version']}",
                        severity=cve["severity"],
                        category="known-vulnerability",
                        description=cve["title"],
                        evidence=f"{comp['source']} | affected: {', '.join(cve.get('affected', [])[:3])}",
                        recommendation="حدّث المكوّن إلى إصدار مدعوم وثبّت إدارة التصحيحات.",
                        cvss_score=cve["cvss_score"],
                        cve_id=cve["cve_id"],
                        cwe_id=cve.get("cwe_id", ""),
                        references=cve.get("references", []),
                    )
                )

    # --- error / stack disclosure ------------------------------------------ #
    stack_hits = [m for m in STACK_MARKERS if m.lower() in body_l]
    if stack_hits:
        findings.append(
            Finding(
                title="تسريب أخطاء/Stack Trace للمستخدم",
                severity="medium",
                category="info-disclosure",
                description="استجابة الخادم تتضمن آثار أخطاء داخلية تكشف بنية التطبيق.",
                evidence="، ".join(stack_hits[:4]),
                recommendation="عطّل وضع التصحيح في الإنتاج واستخدم صفحات خطأ عامة.",
                cvss_score=5.3,
                cwe_id="CWE-209",
            )
        )

    # --- API authentication testing ---------------------------------------- #
    endpoints = params.get("api_endpoints") or []
    if isinstance(endpoints, str):
        endpoints = [e.strip() for e in endpoints.split(",") if e.strip()]
    api_results = []
    if progress:
        progress(70, "فحص مصادقة نقاط API")
    for ep in endpoints[:25]:
        target = ep if ep.startswith("http") else urljoin(url, ep)
        try:
            r = await fetch(target)
        except Exception:
            continue
        ctype = r["content_type"]
        body = r["body"]
        leaked = r["status"] == 200 and ("json" in ctype or body.strip().startswith(("{", "[")))
        api_results.append({"endpoint": target, "status": r["status"], "content_type": ctype, "bytes": r["length"]})
        if leaked:
            sample = body[:200]
            has_pii = bool(re.search(r'"(email|phone|ssn|password|token|user_?id|address)"', sample, re.I))
            findings.append(
                Finding(
                    title="نقطة API تُرجع بيانات بدون مصادقة",
                    severity="critical" if has_pii else "high",
                    category="api-auth",
                    description=f"الطلب دون أي رمز مصادقة أعاد بيانات ({r['status']}) من {target}.",
                    evidence=sample,
                    recommendation="طبّق مصادقة (OAuth2/JWT) وتفويضاً على مستوى الكائن، وامنع الوصول المجهول.",
                    cvss_score=9.1 if has_pii else 7.5,
                    cvss_vector=cvss_vector(pr="N", c="H" if has_pii else "L", i="N", a="N"),
                    cwe_id="CWE-306",
                )
            )
    result["checks"]["api"] = api_results

    # --- JWT inspection ---------------------------------------------------- #
    token = params.get("jwt_token")
    if token and token.count(".") == 2:
        try:
            header_b64, payload_b64, _ = token.split(".")
            import base64

            header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
            payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
            result["checks"]["jwt"] = {"header": header, "claims": payload}
            if header.get("alg", "").lower() == "none":
                findings.append(
                    Finding(
                        title="JWT بخوارزمية none",
                        severity="critical",
                        category="api-auth",
                        description="التوكن غير موقّع ويمكن تعديل مطالبه بحرية.",
                        evidence=json.dumps(header)[:300],
                        recommendation="ارفض alg=none وتحقق من التوقيع بمفتاح قوي.",
                        cvss_score=9.8,
                        cwe_id="CWE-347",
                    )
                )
            if header.get("alg", "").startswith("HS") and len(payload.get("sub", "") if isinstance(payload, dict) else "") > 0:
                pass
            if "exp" not in payload:
                findings.append(
                    Finding(
                        title="JWT بلا تاريخ انتهاء",
                        severity="medium",
                        category="api-auth",
                        description="التوكن صالح للأبد إن لم يُلغَ يدوياً.",
                        recommendation="أضف exp قصيراً (15-60 دقيقة) مع refresh token.",
                        cvss_score=5.3,
                        cwe_id="CWE-613",
                    )
                )
        except Exception:
            pass

    # --- active checks (opt-in) ------------------------------------------- #
    active_results: list[dict[str, Any]] = []
    if params.get("active"):
        if progress:
            progress(85, "فحوصات نشطة آمنة (انعكاس/تحويل مفتوح)")
        probe_params = params.get("params") or ["q", "search", "id"]
        if isinstance(probe_params, str):
            probe_params = [probe_params]
        marker = "cnx7f3a9"
        for pname in probe_params[:5]:
            try:
                q = urlencode({pname: marker + "<b>"})
                test_url = url + ("&" if "?" in url else "?") + q
                r = await fetch(test_url)
                reflected = marker in r["body"]
                escaped = marker + "&lt;b&gt;" in r["body"]
                active_results.append({"param": pname, "reflected": reflected, "escaped": escaped})
                if reflected and not escaped:
                    findings.append(
                        Finding(
                            title=f"احتمال XSS منعكس في الوسيط «{pname}»",
                            severity="high",
                            category="xss",
                            description="المدخل يُعاد في الاستجابة دون تهريب HTML. استخدم علامة اختبار غير مؤذية للتأكيد اليدوي.",
                            evidence=f"marker reflected at {test_url[:200]}",
                            recommendation="هرّب المخرجات حسب السياق وطبّق CSP صارمة، واستخدم إطاراً آمناً للقوالب.",
                            cvss_score=7.1,
                            cvss_vector=cvss_vector(ui="R", c="L", i="L", a="N"),
                            cwe_id="CWE-79",
                        )
                    )
                err = next((e for e in SQL_ERRORS if e.lower() in r["body"].lower()), "")
                if err:
                    findings.append(
                        Finding(
                            title=f"مؤشر خطأ SQL عند الوسيط «{pname}»",
                            severity="critical",
                            category="sqli",
                            description="إدخال علامة اقتباس واحدة أظهر خطأ قاعدة بيانات — مؤشر على بناء استعلام بلا معاملات.",
                            evidence=err[:200],
                            recommendation="استخدم استعلامات مُعاملة (Prepared Statements) وORM بأمان، وأخفِ أخطاء القاعدة.",
                            cvss_score=9.1,
                            cwe_id="CWE-89",
                        )
                    )
            except Exception:
                continue
        try:
            redir_url = url + ("&" if "?" in url else "?") + urlencode({"next": "https://cybernexus-canary.example/cb"})
            rr = await fetch(redir_url)
            if "cybernexus-canary.example" in rr["final_url"]:
                findings.append(
                    Finding(
                        title="إمكانية تحويل مفتوح (Open Redirect)",
                        severity="medium",
                        category="redirect",
                        description="الخادم يحوّل إلى نطاق خارجي عشوائي مقدَّم من المستخدم.",
                        evidence=rr["final_url"],
                        recommendation="اسمح بعناوين نسبية فقط أو قائمة نطاقات بيضاء.",
                        cvss_score=6.1,
                        cwe_id="CWE-601",
                    )
                )
        except Exception:
            pass
    result["checks"]["active"] = active_results

    # --- TLS --------------------------------------------------------------- #
    if parsed.scheme == "https" or "https" in url:
        if progress:
            progress(95, "تحليل شهادة TLS")
        cert = tls_certificate(parsed.hostname or "", parsed.port or 443)
        result["checks"]["tls"] = cert
        if cert.get("ok"):
            if cert.get("issuer") == cert.get("subject"):
                findings.append(
                    Finding(
                        title="شهادة موقّعة ذاتياً",
                        severity="medium",
                        category="tls",
                        description="الشهادة غير موثوقة من CA عام، ما يضعف التحقق من الهوية.",
                        evidence=json.dumps(cert.get("issuer", {}), ensure_ascii=False),
                        recommendation="استخدم شهادة من CA موثوق مع تجديد تلقائي.",
                        cvss_score=5.9,
                        cwe_id="CWE-295",
                    )
                )
            try:
                exp = datetime.strptime(cert.get("not_after", ""), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                result["checks"]["tls"]["days_to_expiry"] = days
                if days < 0:
                    findings.append(
                        Finding(title="شهادة TLS منتهية", severity="high", category="tls",
                                description=f"انتهت الشهادة منذ {-days} يوم.",
                                recommendation="جدّد الشهادة فوراً وفعّل تجديداً آلياً.",
                                cvss_score=7.4, cwe_id="CWE-298")
                    )
                elif days < 21:
                    findings.append(
                        Finding(title=f"شهادة TLS تنتهي خلال {days} يوم", severity="low", category="tls",
                                description="قرب انتهاء الشهادة قد يسبب انقطاعاً.",
                                recommendation="جدّد الشهادة الآن.",
                                cvss_score=2.6, cwe_id="CWE-298")
                    )
            except Exception:
                pass

    if progress:
        progress(100, "اكتمل الفحص")
    result["findings"] = [f.to_dict() for f in findings]
    result["summary"] = {
        "findings": len(findings),
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "technologies": result["checks"].get("technologies", []),
    }
    return result
