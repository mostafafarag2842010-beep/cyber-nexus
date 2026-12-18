"""Shared engine primitives: finding schema, severity maths, port tables."""
from __future__ import annotations

import hashlib
import ipaddress
import math
import socket
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 0}


@dataclass
class Finding:
    title: str
    severity: str = "info"
    category: str = "general"
    description: str = ""
    evidence: str = ""
    recommendation: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cve_id: str = ""
    cwe_id: str = ""
    references: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def cvss_vector(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H") -> str:
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


def cvss_estimate(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H") -> float:
    """Compute an approximate CVSS 3.1 base score (defensive rounding)."""
    avw = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[av]
    acw = {"L": 0.77, "H": 0.44}[ac]
    changed = s == "C"
    prw = {"N": 0.85, "L": 0.62 if changed else 0.68, "H": 0.27 if changed else 0.5}[pr]
    uiw = {"N": 0.85, "R": 0.62}[ui]
    weight = {"H": 0.56, "L": 0.22, "N": 0.0}

    def impact(c, i, a):
        iss = 1 - ((1 - weight[c]) * (1 - weight[i]) * (1 - weight[a]))
        if changed:
            return 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        return 6.42 * iss

    def exploitability():
        return 8.22 * avw * acw * prw * uiw

    imp = impact(c, i, a)
    if imp <= 0:
        return 0.0
    expl = exploitability()
    raw = min(1.08 * (imp + expl), 10.0) if changed else min(imp + expl, 10.0)
    return math.ceil(raw * 10) / 10


TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 162, 389, 443, 445,
    465, 512, 513, 514, 587, 623, 636, 873, 902, 993, 995, 1080, 1099, 1433,
    1521, 1723, 1883, 2049, 2082, 2083, 2181, 2222, 2375, 2376, 2483, 3000,
    3128, 3306, 3389, 3690, 4000, 4369, 4443, 4505, 4506, 5000, 5432, 5555,
    5601, 5672, 5900, 5984, 5985, 5986, 6379, 6443, 7001, 7002, 7077, 8000,
    8008, 8009, 8010, 8080, 8081, 8088, 8090, 8180, 8443, 8888, 9000, 9001,
    9042, 9090, 9092, 9200, 9300, 9443, 10000, 10250, 11211, 15672, 16379,
    27017, 27018, 50000, 50070, 61616,
]

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    512: "exec", 513: "login", 514: "shell", 587: "submission", 623: "ipmi",
    636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks",
    1099: "rmi", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 3000: "node-http",
    3128: "squid", 3306: "mysql", 3389: "rdp", 3690: "svn", 4000: "http-alt",
    4369: "epmd", 4443: "https-alt", 5000: "http-alt", 5432: "postgres",
    5555: "adb", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 5986: "winrm-ssl", 6379: "redis", 6443: "k8s-api",
    7001: "weblogic", 7002: "weblogic-ssl", 7077: "spark", 8000: "http-alt",
    8008: "http-alt", 8009: "ajp", 8010: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8088: "http-alt", 8090: "http-alt", 8180: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9001: "tor-orport",
    9042: "cassandra", 9090: "http-alt", 9092: "kafka", 9200: "elasticsearch",
    9300: "elasticsearch", 9443: "https-alt", 10000: "webmin", 10250: "kubelet",
    11211: "memcached", 15672: "rabbitmq-mgmt", 16379: "redis-alt",
    27017: "mongodb", 27018: "mongodb", 50000: "db2", 50070: "hdfs", 61616: "activemq",
}

RISKY_PORTS = {
    21: ("FTP مفتوح", "medium", "FTP لا يشفّر البيانات ولا بيانات الاعتماد؛ استخدم SFTP/FTPS."),
    23: ("Telnet مفتوح", "high", "Telnet يرسل بيانات الاعتماد نصاً صريحاً؛ عطّله فوراً."),
    69: ("TFTP مفتوح", "medium", "TFTP بلا مصادقة؛ قيّد الوصول أو عطّله."),
    111: ("rpcbind مكشوف", "medium", "rpcbind يكشف خدمات RPC؛ قيّده على الشبكة الداخلية."),
    135: ("MSRPC مكشوف", "medium", "لا تعرّض MSRPC للإنترنت."),
    139: ("NetBIOS مكشوف", "high", "NetBIOS/SMB على الإنترنت خطر كبير (WannaCry/EnternetBlue)."),
    389: ("LDAP مكشوف", "medium", "LDAP غير مشفّر قد يسرّب بنية الدليل؛ استخدم LDAPS."),
    445: ("SMB مكشوف", "critical", "SMB مكشوف للإنترنت = خطر استغلال مباشر (EternalBlue). احجبه فوراً."),
    512: ("rexec مكشوف", "high", "خدمات r-commands قديمة وغير آمنة؛ عطّلها."),
    513: ("rlogin مكشوف", "high", "rlogin بلا تشفير؛ عطّله."),
    514: ("rsh مكشوف", "high", "rsh بلا مصادقة قوية؛ عطّله."),
    873: ("rsync مكشوف", "medium", "rsync بلا مصادقة قد يسمح بسحب/دفع ملفات."),
    1433: ("MSSQL مكشوف", "high", "قاعدة بيانات يجب ألا تكون على الإنترنت."),
    2049: ("NFS مكشوف", "high", "NFS بلا مصادقة قوية؛ اربطه بالشبكة الداخلية فقط."),
    2375: ("Docker API بلا TLS", "critical", "Docker API مكشوف = سيطرة كاملة على المضيف. أشهر سبب لاختراق سحابي."),
    2376: ("Docker API", "high", "تحقّق من شهادات TLS ومن تقييد المصدر."),
    3306: ("MySQL مكشوف", "high", "قاعدة بيانات على الإنترنت؛ قيّدها بجدار ناري."),
    3389: ("RDP مكشوف", "critical", "RDP على الإنترنت هدف رئيسي للفدية (BlueKeep/Brute force)."),
    5432: ("PostgreSQL مكشوف", "high", "قاعدة بيانات على الإنترنت؛ قيّدها."),
    5555: ("ADB مكشوف", "critical", "ADB عبر الشبكة = تحكم كامل بالجهاز. عطّل wireless debugging."),
    5900: ("VNC مكشوف", "high", "VNC غالباً بلا تشفير/كلمة مرور ضعيفة."),
    5985: ("WinRM مكشوف", "high", "WinRM على الإنترنت سطح هجوم خطير."),
    5986: ("WinRM SSL", "medium", "قيّد الوصول وتحقق من الشهادات."),
    6379: ("Redis مكشوف", "critical", "Redis بلا مصادقة افتراضياً = كتابة مفاتيح/RCE. اربطه بـ localhost."),
    9200: ("Elasticsearch مكشوف", "critical", "غالباً بلا مصادقة ويكشف كل البيانات."),
    9300: ("Elasticsearch transport", "high", "طبقة النقل يجب ألا تُعرّض."),
    10250: ("Kubelet API مكشوف", "critical", "Kubelet بلا مصادقة = تنفيذ أوامر في العنقود."),
    11211: ("Memcached مكشوف", "high", "يُستخدم في تضخيم DDoS ويسبب انكشاف البيانات."),
    15672: ("RabbitMQ management", "high", "لوحة إدارة مكشوفة؛ قيّدها."),
    27017: ("MongoDB مكشوف", "critical", "MongoDB بلا مصادقة تقليدياً = تسريب كامل."),
    50070: ("HDFS NameNode UI", "high", "يسمح باستكشاف/حذف ملفات HDFS."),
}


def tcp_probe(host: str, port: int, timeout: float = 1.2) -> tuple[bool, str]:
    """Attempt a TCP connect and grab a short banner (safe, read-only)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = ""
            try:
                sock.sendall(b"\r\n")
                data = sock.recv(512)
                banner = data.decode("utf-8", "replace").strip()
            except OSError:
                pass
            return True, banner
    except (OSError, socket.timeout):
        return False, ""


def tls_certificate(host: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    candidates = resolve(host) or [host]
    try:
        with socket.create_connection((candidates[0], port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                der = tls.getpeercert(binary_form=True) or b""
                return {
                    "ok": True,
                    "version": tls.version(),
                    "cipher": (tls.cipher() or ("", "", 0))[0],
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore", ""),
                    "not_after": cert.get("notAfter", ""),
                    "san": [v for k, v in cert.get("subjectAltName", [])],
                    "fingerprint_sha256": hashlib.sha256(der).hexdigest() if der else "",
                }
    except (ssl.SSLError, OSError, socket.timeout) as exc:
        return {"ok": False, "error": str(exc)}


def normalize_host(value: str) -> str:
    value = value.strip()
    if "://" in value:
        from urllib.parse import urlparse

        value = urlparse(value).hostname or ""
    if value.startswith("["):
        return value.split("]")[0].lstrip("[")
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


_DNS_CACHE: dict[str, tuple[float, list[str]]] = {}


def resolve(value: str) -> list[str]:
    """Resolve a name to IPv4 addresses: system resolver first, then DNS-over-HTTPS.

    The DoH fallback keeps the engine functional on hosts whose local resolver is
    restricted (containers, hardened CI runners) without weakening TLS checks.
    """
    import time as _time

    host = normalize_host(value).strip().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    now = _time.time()
    cached = _DNS_CACHE.get(host)
    if cached and cached[0] > now:
        return cached[1]

    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
    except (socket.gaierror, OSError):
        ips = []

    if not ips:
        try:
            import httpx

            resp = httpx.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": host, "type": "A"},
                headers={"accept": "application/dns-json"},
                timeout=8.0,
            )
            if resp.status_code == 200:
                ips = sorted({a.get("data", "") for a in resp.json().get("Answer", []) if a.get("type") == 1})
        except Exception:
            ips = []

    _DNS_CACHE[host] = (now + 300, ips)
    return ips


def is_private_target(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_reserved


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
