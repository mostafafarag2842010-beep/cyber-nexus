"""Network security engine.

Backends:
  * ``nmap``  — used automatically when the binary exists (service/version detection).
  * ``native``— pure-Python asynchronous TCP connect scanner (always available).

Both are read-only: no exploitation, no payload delivery, no brute force.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import subprocess
from typing import Any, Callable, Iterable

import httpx

from ..settings import settings
from .base import (
    PORT_SERVICES,
    RISKY_PORTS,
    TOP_PORTS,
    Finding,
    cvss_estimate,
    cvss_vector,
    normalize_host,
    resolve,
    tcp_probe,
    tls_certificate,
)

Progress = Callable[[int, str], None] | None


def nmap_available() -> bool:
    return shutil.which(settings.nmap_path) is not None


async def _probe(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> tuple[int, bool, str]:
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        except (OSError, asyncio.TimeoutError):
            return port, False, ""
        banner = ""
        try:
            writer.write(b"\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=1.0)
            banner = data.decode("utf-8", "replace").strip()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        return port, True, banner


async def _scan_ports(host: str, ports: Iterable[int], timeout: float, concurrency: int = 200) -> list[dict[str, Any]]:
    sem = asyncio.Semaphore(concurrency)
    port_list = list(ports)
    results: list[dict[str, Any]] = []
    batch = 512
    for start in range(0, len(port_list), batch):
        chunk = port_list[start : start + batch]
        outcome = await asyncio.gather(*(_probe(host, p, timeout, sem) for p in chunk))
        for port, open_, banner in outcome:
            if open_:
                results.append(
                    {
                        "port": port,
                        "protocol": "tcp",
                        "state": "open",
                        "service": PORT_SERVICES.get(port, "unknown"),
                        "banner": banner[:300],
                    }
                )
        await asyncio.sleep(min(0.4, 12 / max(settings.scan_rate_limit_per_second, 1) * 0.02))
    return sorted(results, key=lambda r: r["port"])


def _nmap_scan(host: str, ports: list[int], timeout: float) -> dict[str, Any]:
    args = [
        settings.nmap_path, "-Pn", "-sT", "-sV", "--version-light",
        "-T4", "--max-retries", "2", "--host-timeout", f"{int(timeout * 6)}s",
        "-p", ",".join(str(p) for p in ports), "-oX", "-", host,
    ]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout * 12, check=False)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"nmap exited {proc.returncode}: {proc.stderr[:200]}")
    import xml.etree.ElementTree as ET

    root = ET.fromstring(proc.stdout)
    out: list[dict[str, Any]] = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        out.append(
            {
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"),
                "state": "open",
                "service": (service.get("name") if service is not None else "") or "unknown",
                "product": (service.get("product") if service is not None else "") or "",
                "version": (service.get("version") if service is not None else "") or "",
                "banner": "",
            }
        )
    return {"ports": out, "engine": "nmap"}


def parse_ports(spec: str | None) -> list[int]:
    """Accepts '22,80,443' or '1-1024' or a mix. Always bounded by MAX_SCAN_PORTS."""
    if not spec:
        return TOP_PORTS
    ports: set[int] = set()
    for chunk in str(spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            try:
                lo, hi = chunk.split("-", 1)
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            if lo_i < 1 or hi_i > 65535 or hi_i < lo_i:
                continue
            if hi_i - lo_i + 1 > settings.max_scan_ports:
                hi_i = lo_i + settings.max_scan_ports - 1
            ports.update(range(lo_i, hi_i + 1))
        else:
            try:
                p = int(chunk)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.add(p)
        if len(ports) >= settings.max_scan_ports:
            break
    return sorted(ports)[: settings.max_scan_ports] or TOP_PORTS


async def scan_network(target: str, params: dict[str, Any], progress: Progress = None) -> dict[str, Any]:
    host = normalize_host(target)
    ports = parse_ports(params.get("ports"))
    timeout = float(params.get("timeout", settings.scan_connect_timeout))
    result: dict[str, Any] = {
        "target": host,
        "started_at": __import__("datetime").datetime.utcnow().isoformat() + "Z",
        "ports_requested": len(ports),
        "findings": [],
        "addresses": resolve(host),
        "host_up": False,
    }
    findings: list[Finding] = []

    if progress:
        progress(10, f"تحليل DNS للهدف {host}")

    if not result["addresses"]:
        findings.append(
            Finding(
                title="فشل تحليل اسم النطاق (DNS)",
                severity="info",
                category="network",
                description="لم يتمكن المحرك من تحليل الهدف إلى عنوان IP. قد يكون النطاق غير موجود أو محجوباً.",
                evidence=f"target={host}",
                recommendation="تحقق من صحة النطاق وسجلات DNS قبل إعادة الفحص.",
            )
        )
        result["findings"] = [f.to_dict() for f in findings]
        result["error"] = "dns_resolution_failed"
        return result

    ip = result["addresses"][0]
    result["ip"] = ip
    if progress:
        progress(25, "مسح المنافذ (TCP connect)")

    if nmap_available() and params.get("engine") != "native":
        try:
            nmap_out = await asyncio.to_thread(_nmap_scan, ip, ports, timeout)
            result["ports"] = nmap_out["ports"]
            result["engine"] = "nmap"
        except Exception as exc:  # fall back to native, never fail the job
            result["engine_warning"] = f"nmap fallback: {exc}"[:200]
            result["engine"] = "native"
    if "ports" not in result:
        result["ports"] = await _scan_ports(ip, ports, timeout)
        result["engine"] = "native"

    result["host_up"] = bool(result["ports"])
    open_ports = {p["port"] for p in result["ports"]}

    if progress:
        progress(70, "تحليل الخدمات المكشوفة")

    for port in sorted(open_ports):
        if port in RISKY_PORTS:
            title, sev, rec = RISKY_PORTS[port]
            findings.append(
                Finding(
                    title=title,
                    severity=sev,
                    category="exposed-service",
                    description=f"المنفذ {port}/tcp مفتوح على {host} ({ip}) والخدمة المتوقعة: {PORT_SERVICES.get(port, 'unknown')}.",
                    evidence=json.dumps(
                        {"port": port, "service": PORT_SERVICES.get(port), "banner": _banner_of(result["ports"], port)},
                        ensure_ascii=False,
                    ),
                    recommendation=rec,
                    cvss_score=cvss_estimate(av="N", ac="L", pr="N", ui="N", c="H" if sev in ("critical", "high") else "L", i="L", a="L"),
                    cvss_vector=cvss_vector(c="H" if sev in ("critical", "high") else "L", i="L", a="L"),
                    cwe_id="CWE-1327",
                )
            )

    if 443 in open_ports or 8443 in open_ports:
        for p in (443, 8443):
            if p not in open_ports:
                continue
            cert = tls_certificate(host, p)
            result.setdefault("tls", {})[str(p)] = cert
            if not cert.get("ok"):
                findings.append(
                    Finding(
                        title=f"فشل/ضعف في TLS على المنفذ {p}",
                        severity="medium",
                        category="tls",
                        description="تعذّر إتمام مصافحة TLS بشكل صحيح أو أن الشهادة غير صالحة.",
                        evidence=str(cert.get("error", ""))[:400],
                        recommendation="تحقق من صحة الشهادة وسلسلة الثقة وإصدار TLS.",
                        cvss_score=5.3,
                        cwe_id="CWE-295",
                    )
                )
            else:
                ver = cert.get("version", "")
                if ver in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append(
                        Finding(
                            title=f"إصدار TLS قديم ({ver}) على المنفذ {p}",
                            severity="high",
                            category="tls",
                            description=f"الخادم يقبل {ver} وهو إصدار مهمَل وغير آمن.",
                            evidence=json.dumps(cert, ensure_ascii=False)[:800],
                            recommendation="عطّل TLS 1.0/1.1 واسمح فقط بـ TLS 1.2/1.3 مع مجموعات تشفير حديثة.",
                            cvss_score=7.4,
                            cvss_vector=cvss_vector(ac="H", c="H", i="N", a="N"),
                            cwe_id="CWE-327",
                        )
                    )
                if cert.get("version") == "TLSv1.3":
                    pass

    # --- DNS posture -------------------------------------------------------- #
    if progress:
        progress(85, "تحليل سجلات DNS والبريد")
    dns_info = await dns_security(host)
    result["dns"] = dns_info
    findings.extend(dns_info["findings"])

    result["findings"] = [f.to_dict() for f in findings]
    result["summary"] = {
        "open_ports": len(open_ports),
        "findings": len(findings),
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
    }
    if progress:
        progress(100, "اكتمل فحص الشبكة")
    return result


def _banner_of(ports: list[dict[str, Any]], port: int) -> str:
    for p in ports:
        if p.get("port") == port:
            return (p.get("banner") or p.get("product") or "")[:200]
    return ""


async def _doh(name: str, rtype: str) -> list[str]:
    """DNS over HTTPS query against Cloudflare resolver (JSON API)."""
    url = "https://cloudflare-dns.com/dns-query"
    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get(url, params={"name": name, "type": rtype}, headers={"accept": "application/dns-json"})
        if resp.status_code != 200:
            return []
        data = resp.json()
        return [a.get("data", "").strip('"') for a in data.get("Answer", []) if a.get("type") in (16, 15, 2, 5, 1, 28)]


async def dns_security(domain: str) -> dict[str, Any]:
    try:
        ipaddress.ip_address(domain)
        return {"skipped": True, "reason": "target is an IP address", "findings": []}
    except ValueError:
        pass

    out: dict[str, Any] = {"records": {}, "findings": []}
    findings: list[Finding] = []
    checks = {"A": "A", "AAAA": "AAAA", "MX": "MX", "NS": "NS", "TXT": "TXT", "CAA": "CAA"}
    for key, rtype in checks.items():
        try:
            out["records"][key] = await _doh(domain, rtype)
        except Exception:
            out["records"][key] = []

    txt = " ".join(out["records"].get("TXT", [])).lower()
    has_spf = "v=spf1" in txt
    has_dmarc = "_dmarc" in txt
    if out["records"].get("MX") and not has_spf:
        findings.append(
            Finding(
                title="سجلات SPF غير موجودة",
                severity="medium",
                category="dns",
                description="النطاق يستقبل بريداً (MX موجود) لكن بلا سياسة SPF، ما يسهّل انتحال البريد.",
                evidence=f"MX={out['records'].get('MX')}",
                recommendation='أضف سجل TXT: "v=spf1 include:<مزوّدك> -all"',
                cvss_score=5.3,
                cwe_id="CWE-290",
            )
        )
    try:
        dmarc = await _doh(f"_dmarc.{domain}", "TXT")
        out["records"]["DMARC"] = dmarc
        if out["records"].get("MX") and not dmarc:
            findings.append(
                Finding(
                    title="سياسة DMARC مفقودة",
                    severity="medium",
                    category="dns",
                    description="لا يوجد سجل DMARC؛ يمكن انتحال بريد النطاق ولن يصل تقرير بذلك.",
                    evidence=f"_dmarc.{domain} → لا سجلات",
                    recommendation="أضف TXT على _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@...",
                    cvss_score=5.3,
                    cwe_id="CWE-290",
                )
            )
        elif dmarc and "p=none" in " ".join(dmarc).lower():
            findings.append(
                Finding(
                    title="DMARC في وضع المراقبة فقط (p=none)",
                    severity="low",
                    category="dns",
                    description="السياسة p=none لا تمنع انتحال البريد، فقط تراقب.",
                    evidence=" ".join(dmarc)[:400],
                    recommendation="انتقل تدريجياً إلى p=quarantine ثم p=reject.",
                    cvss_score=3.1,
                )
            )
    except Exception:
        pass

    if not out["records"].get("CAA"):
        findings.append(
            Finding(
                title="لا توجد سجلات CAA",
                severity="low",
                category="dns",
                description="بدون CAA يمكن لأي CA إصدار شهادة للنطاق.",
                recommendation="أضف سجل CAA يحدد الجهات المسموح لها بإصدار الشهادات.",
                cvss_score=3.7,
                cwe_id="CWE-295",
            )
        )
    out["findings"] = findings
    return out


# --------------------------------------------------------------------------- #
# Firewall configuration assessment (analysis of exported rulesets)
# --------------------------------------------------------------------------- #
def assess_firewall(ruleset: str) -> dict[str, Any]:
    """Heuristic review of an exported firewall ruleset (iptables/nft/ufw/pf)."""
    lines = [ln.strip() for ln in ruleset.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    findings: list[Finding] = []
    lower = ruleset.lower()

    def is_allow(line: str) -> bool:
        low = line.lower()
        return "accept" in low or " allow" in low or low.startswith("pass ")

    def source_open(line: str) -> bool:
        tokens = line.split()
        for idx, token in enumerate(tokens):
            if token.lower() in ("-s", "--source", "src", "from"):
                if idx + 1 >= len(tokens):
                    return False
                return tokens[idx + 1].lower() in ("0.0.0.0/0", "any", "::/0", "all")
        return True  # no source clause -> kernel default 0.0.0.0/0

    def describes_any_port(line: str) -> bool:
        low = line.lower()
        for marker in ("1:65535", "0:65535", "0-65535", "1-65535", ":any", "port any"):
            if marker in low:
                return True
        return "any" in low.split()

    has_default_deny = bool(re.search(r"(-p|policy)\s+(drop|deny|reject)", lower)) or "default deny" in lower

    permissive = [
        ln for ln in lines
        if is_allow(ln) and source_open(ln) and "lo" != ln.split()[-1] and "127.0.0.1" not in ln
    ]
    wide = [ln for ln in permissive if describes_any_port(ln)]

    if not has_default_deny:
        findings.append(
            Finding(
                title="لا توجد سياسة افتراضية للحجب (Default Deny)",
                severity="high",
                category="firewall",
                description="قواعد الجدار الناري لا تُظهر سياسة افتراضية للحجب، أي أن أي مصدر قد يُسمح له افتراضياً.",
                evidence=(lines[0][:300] if lines else "قواعد فارغة"),
                recommendation="اضبط السياسة الافتراضية على DROP/REJECT للمدخلات، واسمح فقط بالمنافذ اللازمة.",
                cvss_score=7.5,
                cvss_vector=cvss_vector(c="H", i="L", a="N"),
                cwe_id="CWE-284",
            )
        )

    if wide:
        findings.append(
            Finding(
                title="قواعد تسمح بكل المنافذ من أي مصدر",
                severity="critical",
                category="firewall",
                description="وُجدت قواعد تسمح بالمرور من أي مصدر إلى كل المنافذ، وهذا يلغي فائدة الجدار الناري.",
                evidence="\n".join(wide[:5])[:800],
                recommendation="قيّد القواعد بالمصادر والمنافذ المطلوبة فقط.",
                cvss_score=9.1,
                cvss_vector=cvss_vector(c="H", i="H", a="N"),
                cwe_id="CWE-284",
            )
        )
    elif len(permissive) > 10:
        findings.append(
            Finding(
                title=f"عدد كبير من قواعد السماح العامة ({len(permissive)})",
                severity="medium",
                category="firewall",
                description="كثرة قواعد السماح الواسعة تزيد سطح الهجوم وتصعّب التدقيق.",
                evidence="\n".join(permissive[:5])[:600],
                recommendation="راجع القواعد واحذف غير المستخدم، وطبّق مبدأ أقل صلاحية.",
                cvss_score=5.3,
                cwe_id="CWE-284",
            )
        )

    exposed = sorted({p for p in ("22", "3389", "445", "3306", "5432", "6379", "9200") if p in ruleset})
    exposed_public = [ln for ln in lines if is_allow(ln) and source_open(ln) and any(p in ln for p in exposed)]
    if exposed_public:
        findings.append(
            Finding(
                title="منافذ إدارة/قواعد بيانات مفتوحة للعالم",
                severity="high",
                category="firewall",
                description="القواعد تسمح بالوصول من أي مصدر إلى منافذ حساسة: " + ", ".join(exposed) + ".",
                evidence="\n".join(exposed_public[:5])[:600],
                recommendation="استخدم VPN أو قائمة مصادر محددة (allowlist) لمنافذ الإدارة.",
                cvss_score=8.1,
                cwe_id="CWE-284",
            )
        )

    if "log" not in lower:
        findings.append(
            Finding(
                title="لا يوجد تسجيل للقواعد (Logging)",
                severity="low",
                category="firewall",
                description="بدون تسجيل للحركة المرفوضة يصعب كشف محاولات الاختراق.",
                recommendation="أضف تسجيلاً للحركة المرفوضة وأرسل السجلات إلى SIEM.",
                cvss_score=3.1,
                cwe_id="CWE-778",
            )
        )

    return {
        "rules_total": len(lines),
        "default_deny": has_default_deny,
        "permissive_rules": len(permissive),
        "findings": [f.to_dict() for f in findings],
    }


# --------------------------------------------------------------------------- #
# Suspicious connection detection from captured socket tables (ss/netstat)
# --------------------------------------------------------------------------- #
SUSPICIOUS_PORTS = {
    4444: "Metasploit default handler",
    1337: "backdoor/leet",
    31337: "Back Orifice",
    6667: "IRC (botnet C2)",
    6697: "IRC TLS (botnet C2)",
    9001: "Tor ORPort",
    9050: "Tor SOCKS proxy",
    8888: "common C2 proxy",
    5555: "ADB / Android debug",
    12345: "NetBus",
}


def analyze_connections(table: str) -> dict[str, Any]:
    """Parse `ss`/`netstat` output and flag C2-like peers or beaconing patterns."""
    findings: list[Finding] = []
    peers: dict[str, int] = {}
    rows = 0
    for raw in table.splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith(("netid", "active", "proto", "state", "local address", "recv-q")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        peer = parts[-1]
        host_part, sep, port_part = peer.rpartition(":")
        if not sep:
            continue
        port_part = port_part.strip("]")
        if not port_part.isdigit():
            continue
        host = host_part.strip("[]")
        if not host or host in ("*", "0.0.0.0"):
            continue
        rows += 1
        peers[host] = peers.get(host, 0) + 1
        port = int(port_part)
        if port in SUSPICIOUS_PORTS:
            findings.append(
                Finding(
                    title=f"اتصال خارجي إلى منفذ مشبوه {port}",
                    severity="high",
                    category="c2",
                    description=f"المنفذ {port} مرتبط بأنماط C2/Backdoor ({SUSPICIOUS_PORTS[port]}).",
                    evidence=line[:400],
                    recommendation="تحقق من العملية المسؤولة، وعزل الجهاز، وفحصه بحثاً عن برمجيات خبيثة.",
                    cvss_score=7.5,
                    cwe_id="CWE-506",
                )
            )
    for host, count in sorted(peers.items(), key=lambda kv: -kv[1])[:5]:
        if count >= 25:
            findings.append(
                Finding(
                    title="نمط اتصالات مكثّف إلى مضيف واحد (Beaconing محتمل)",
                    severity="medium",
                    category="c2",
                    description=f"{count} اتصالاً إلى {host} — قد يشير إلى beaconing لبرمجية خبيثة.",
                    evidence=f"peer={host} count={count}",
                    recommendation="راجع العملية المصدرية وقارن التوقيتات مع الكثافة المعتادة.",
                    cvss_score=5.3,
                    cwe_id="CWE-506",
                )
            )
    return {"rows": rows, "unique_peers": len(peers), "findings": [f.to_dict() for f in findings]}


# --------------------------------------------------------------------------- #
# Wi-Fi survey assessment
# --------------------------------------------------------------------------- #
def assess_wifi(survey_csv: str) -> dict[str, Any]:
    import csv
    import io

    findings: list[Finding] = []
    rows = list(csv.DictReader(io.StringIO(survey_csv)))
    for row in rows[:200]:
        row_l = {k.lower().strip(): (v or "").strip() for k, v in row.items()}
        ssid = row_l.get("ssid") or row_l.get("essid") or "?"
        enc = (row_l.get("encryption") or row_l.get("security") or row_l.get("auth") or "").upper()
        if "OPEN" in enc or enc in ("", "NONE"):
            sev, cve = "high", "CWE-319"
            findings.append(
                Finding(
                    title=f"شبكة لاسلكية مفتوحة: {ssid}",
                    severity=sev,
                    category="wifi",
                    description="الشبكة بلا تشفير؛ يمكن اعتراض كل الحركة.",
                    evidence=json.dumps(row_l, ensure_ascii=False)[:500],
                    recommendation="استخدم WPA2/WPA3-Enterprise مع 802.1X.",
                    cvss_score=7.4,
                    cwe_id=cve,
                )
            )
        if "WEP" in enc:
            findings.append(
                Finding(
                    title=f"تشفير WEP ضعيف: {ssid}",
                    severity="critical",
                    category="wifi",
                    description="WEP مكسور عملياً ويمكن اختراقه في دقائق.",
                    evidence=enc,
                    recommendation="انقل الشبكة إلى WPA3 أو WPA2-Enterprise.",
                    cvss_score=9.1,
                    cwe_id="CWE-327",
                )
            )
        if "WPA3" in enc and "192" in enc:  # WPA3-Enterprise 192-bit suite
            pass
        if "WPS" in enc or row_l.get("wps", "").lower() in ("yes", "1", "true"):
            findings.append(
                Finding(
                    title=f"WPS مُفعّل: {ssid}",
                    severity="medium",
                    category="wifi",
                    description="WPS عرضة لهجوم PIN brute force (Pixie Dust).",
                    evidence=enc,
                    recommendation="عطّل WPS على نقاط الوصول.",
                    cvss_score=5.9,
                    cwe_id="CWE-307",
                )
            )
    return {"networks": len(rows), "findings": [f.to_dict() for f in findings]}
