"""Vulnerability intelligence: curated CVE knowledge base + NVD live sync.

The curated set is deliberately small and *accurate* — each entry is a real,
well-documented CVE used for component-to-CVE matching. Live enrichment pulls
from the NVD 2.0 API when credentials/connectivity are available.
"""
from __future__ import annotations

import re
from typing import Any

import httpx

from ..settings import settings

# product -> list of (affected version predicate, cve payload)
CURATED: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-44228", "title": "Log4Shell RCE in Apache Log4j2 (JNDI lookup)",
        "severity": "critical", "cvss_score": 10.0, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe_id": "CWE-502", "product": "log4j", "affected_max": "2.16.0",
        "description": "JNDI features in Log4j2 do not protect against attacker-controlled LDAP endpoints, enabling remote code execution.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    },
    {
        "cve_id": "CVE-2022-22965", "title": "Spring4Shell: Spring Framework RCE via data binding",
        "severity": "critical", "cvss_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-94", "product": "spring", "affected_max": "5.3.17",
        "description": "A Spring MVC/WebFlux application running on JDK 9+ can be exploited for remote code execution through class loader manipulation.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
    },
    {
        "cve_id": "CVE-2021-34473", "title": "ProxyShell: Microsoft Exchange Server RCE",
        "severity": "critical", "cvss_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-22", "product": "exchange", "affected_max": "15.2.792.10",
        "description": "Microsoft Exchange Server is vulnerable to remote code execution due to unsafe proxy handling.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-34473"],
    },
    {
        "cve_id": "CVE-2014-0160", "title": "Heartbleed: OpenSSL TLS heartbeat information leak",
        "severity": "high", "cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_id": "CWE-125", "product": "openssl", "affected_max": "1.0.1g",
        "description": "A missing bounds check in the TLS heartbeat extension leaks up to 64KB of server memory per request.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"],
    },
    {
        "cve_id": "CVE-2014-6271", "title": "Shellshock: GNU Bash environment variable RCE",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-78", "product": "bash", "affected_max": "4.3",
        "description": "Bash incorrectly executes trailing strings after function definitions in environment variables (CGI exposure).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2014-6271"],
    },
    {
        "cve_id": "CVE-2019-0708", "title": "BlueKeep: Windows RDP remote code execution",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-416", "product": "rdp", "affected_max": "10.0",
        "description": "Pre-authenticated RCE in Remote Desktop Services affecting Windows 7/Server 2008 and later.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"],
    },
    {
        "cve_id": "CVE-2017-0144", "title": "EternalBlue: SMBv1 remote code execution",
        "severity": "critical", "cvss_score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-20", "product": "smb", "affected_max": "1",
        "description": "The SMBv1 server mishandles crafted packets, allowing remote code execution (WannaCry vector).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"],
    },
    {
        "cve_id": "CVE-2021-34527", "title": "PrintNightmare: Windows Print Spooler RCE",
        "severity": "critical", "cvss_score": 8.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-269", "product": "print spooler", "affected_max": "10.0",
        "description": "The Windows Print Spooler allows remote code execution when it loads an attacker-supplied driver.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-34527"],
    },
    {
        "cve_id": "CVE-2020-1472", "title": "Zerologon: Netlogon elevation of privilege",
        "severity": "critical", "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe_id": "CWE-330", "product": "netlogon", "affected_max": "10.0",
        "description": "An unauthenticated attacker can obtain domain-admin by exploiting a weak AES-CFB8 IV in Netlogon.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-1472"],
    },
    {
        "cve_id": "CVE-2022-30190", "title": "Follina: MSDT remote code execution",
        "severity": "high", "cvss_score": 7.8, "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-94", "product": "msdt", "affected_max": "10.0",
        "description": "The Microsoft Support Diagnostic Tool executes arbitrary code via a crafted document.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-30190"],
    },
    {
        "cve_id": "CVE-2021-41773", "title": "Apache HTTP Server path traversal / RCE",
        "severity": "high", "cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_id": "CWE-22", "product": "apache", "affected_max": "2.4.49",
        "description": "A flaw in path normalisation allows traversal outside document root; RCE if mod_cgi is enabled.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
    },
    {
        "cve_id": "CVE-2022-42889", "title": "Text4Shell: Apache Commons Text RCE",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-94", "product": "commons-text", "affected_max": "1.9",
        "description": "StringSubstitutor interpolates attacker-controlled input, enabling code execution via script lookups.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-42889"],
    },
    {
        "cve_id": "CVE-2023-44487", "title": "HTTP/2 Rapid Reset denial of service",
        "severity": "high", "cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe_id": "CWE-400", "product": "http2", "affected_max": "99",
        "description": "Rapid stream cancellation enables record-breaking DDoS amplification against HTTP/2 servers.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
    },
    {
        "cve_id": "CVE-2021-26855", "title": "ProxyLogon: Exchange SSRF leading to auth bypass",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-918", "product": "exchange", "affected_max": "15.1.2176.9",
        "description": "Server-side request forgery in Exchange allows an unauthenticated attacker to impersonate an admin.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-26855"],
    },
    {
        "cve_id": "CVE-2018-13379", "title": "Fortinet FortiOS SSL-VPN path traversal",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-22", "product": "fortios", "affected_max": "6.0.4",
        "description": "Path traversal in the SSL-VPN portal leaks session files containing plaintext credentials.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2018-13379"],
    },
    {
        "cve_id": "CVE-2019-11510", "title": "Pulse Secure VPN arbitrary file read",
        "severity": "critical", "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe_id": "CWE-22", "product": "pulse secure", "affected_max": "9.0",
        "description": "Unauthenticated arbitrary file read exposes private keys and session data.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-11510"],
    },
    {
        "cve_id": "CVE-2023-34362", "title": "MOVEit Transfer SQL injection",
        "severity": "critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-89", "product": "moveit", "affected_max": "2023.0.0",
        "description": "SQL injection in MOVEit Transfer leads to webshell deployment and mass data theft.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-34362"],
    },
    {
        "cve_id": "CVE-2023-4966", "title": "Citrix Bleed: NetScaler session token leak",
        "severity": "critical", "cvss_score": 9.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe_id": "CWE-125", "product": "netscaler", "affected_max": "14.1-8.50",
        "description": "Buffer over-read leaks session tokens, bypassing MFA on NetScaler ADC/Gateway.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-4966"],
    },
]


def _version_tuple(value: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", str(value))
    return tuple(int(p) for p in parts[:4]) if parts else (0,)


def match_product_cves(product: str, version: str) -> list[dict[str, Any]]:
    product_l = product.lower()
    matches = []
    for entry in CURATED:
        token = entry["product"]
        if token not in product_l:
            continue
        if version and _version_tuple(version) <= _version_tuple(entry["affected_max"]):
            matches.append(entry)
    return matches


def lookup(cve_id: str) -> dict[str, Any] | None:
    cve_id = cve_id.strip().upper()
    return next((c for c in CURATED if c["cve_id"] == cve_id), None)


async def nvd_fetch(cve_id: str) -> dict[str, Any] | None:
    """Live NVD 2.0 lookup (used by the UI for enrichment)."""
    headers = {"User-Agent": "CyberNexus/1.0"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": cve_id},
            headers=headers,
        )
        if r.status_code != 200:
            return None
        data = r.json()
        vulns = data.get("vulnerabilities") or []
        if not vulns:
            return None
        cve = vulns[0]["cve"]
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m = metrics[key][0]["cvssData"]
                return {
                    "cve_id": cve["id"],
                    "title": next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""),
                    "description": next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""),
                    "cvss_score": m.get("baseScore", 0.0),
                    "cvss_vector": m.get("vectorString", ""),
                    "severity": (m.get("baseSeverity") or "medium").lower(),
                    "cwe_id": "",
                    "references": [r["url"] for r in cve.get("references", [])][:10],
                    "published_at": cve.get("published", ""),
                    "source": "nvd",
                }
    return None


def seed_payloads() -> list[dict[str, Any]]:
    out = []
    for entry in CURATED:
        out.append(
            {
                "cve_id": entry["cve_id"],
                "title": entry["title"],
                "description": entry["description"],
                "cvss_score": entry["cvss_score"],
                "cvss_vector": entry["cvss_vector"],
                "severity": entry["severity"],
                "cwe_id": entry["cwe_id"],
                "affected": [f"{entry['product']} <= {entry['affected_max']}"],
                "references": entry["references"],
                "published_at": "",
                "source": "curated",
            }
        )
    return out
