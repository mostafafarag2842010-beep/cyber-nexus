"""Engine tests — real sockets, real HTTP server, real file analysis."""
from __future__ import annotations

import asyncio
import hashlib
import http.server
import json
import socket
import threading
from pathlib import Path

import pytest

from app.engines import fakedata, forensics, malware, network, vuln, websec


# --------------------------------------------------------------------------- #
# Local target server
# --------------------------------------------------------------------------- #
class _Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str = "text/html", extra: dict[str, str] | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/.env"):
            self._send(200, b"DB_PASSWORD=supersecret\nAPI_KEY=abc\n", "text/plain")
        elif self.path.startswith("/api/open"):
            self._send(200, json.dumps({"email": "leak@example.com", "user_id": 42}).encode(), "application/json")
        else:
            self._send(200, b"<html><body>hello</body></html>")

    def do_OPTIONS(self):  # noqa: N802
        self._send(204, b"", extra={"Allow": "GET,POST,PUT,DELETE,TRACE"})

    def log_message(self, *args):  # silence
        pass


@pytest.fixture(scope="module")
def target_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_port_scan_detects_open_port(target_server):
    host, port = target_server.split(":")
    result = asyncio.run(network.scan_network(host, {"ports": port, "engine": "native", "timeout": 1.0}))
    assert result["engine"] == "native"
    assert result["host_up"] is True
    assert any(p["port"] == int(port) and p["state"] == "open" for p in result["ports"])


def test_port_scan_reports_closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
    result = asyncio.run(network.scan_network("127.0.0.1", {"ports": str(free_port), "engine": "native"}))
    assert result["ports"] == []


def test_parse_ports_bounds():
    assert network.parse_ports("22,80") == [22, 80]
    ports = network.parse_ports("1-200")
    assert ports[0] == 1 and len(ports) <= 200
    assert 22 in network.parse_ports(None)


def test_web_scan_findings(target_server):
    result = asyncio.run(websec.scan_web(f"http://{target_server}/", {"api_endpoints": ["/api/open"]}))
    titles = [f["title"] for f in result["findings"]]
    assert any("CSP" in t for t in titles)
    assert any("Clickjacking" in t or "X-Frame" in t for t in titles)
    assert any(".env" in t for t in titles)
    assert any("API" in t for t in titles)
    assert any("كوكي" in t for t in titles)
    env_finding = next(f for f in result["findings"] if ".env" in f["title"])
    assert env_finding["severity"] == "critical"


def test_firewall_assessment():
    ruleset = """
    *filter
    :INPUT ACCEPT [0:0]
    -A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
    -A INPUT -s 0.0.0.0/0 -p tcp --dport 3306 -j ACCEPT
    -A INPUT -p tcp --dport 1:65535 -j ACCEPT
    COMMIT
    """
    out = network.assess_firewall(ruleset)
    titles = [f["title"] for f in out["findings"]]
    assert any("Default Deny" in t for t in titles)
    assert any("كل المنافذ" in t for t in titles)
    assert out["default_deny"] is False


def test_connection_analysis_flags_c2_port():
    table = """
    State  Recv-Q Send-Q Local Address:Port  Peer Address:Port
    ESTAB  0 0  10.0.0.5:51000  185.220.101.7:4444
    ESTAB  0 0  10.0.0.5:51001  185.220.101.7:443
    """
    out = network.analyze_connections(table)
    assert out["rows"] == 2
    assert any("4444" in f["title"] for f in out["findings"])


def test_wifi_assessment_flags_open_and_wep():
    csv_data = "ssid,encryption,wps\nCafeFree,OPEN,no\nLegacy,WEP,yes\nCorp,WPA3-Enterprise,yes\n"
    out = network.assess_wifi(csv_data)
    titles = [f["title"] for f in out["findings"]]
    assert any("مفتوحة" in t for t in titles)
    assert any("WEP" in t for t in titles)
    assert any("WPS" in t for t in titles)


def test_forensics_hash_and_metadata(tmp_path: Path):
    sample = tmp_path / "evidence.txt"
    payload = b"evidence payload 12345"
    sample.write_bytes(payload)
    out = forensics.analyze_file(str(sample))
    assert out["hashes"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert out["hashes"]["md5"] == hashlib.md5(payload).hexdigest()
    assert out["size"] == len(payload)
    assert out["entropy"] >= 0
    assert any(e["event"] == "modified" for e in out["timeline"])


def test_malware_static_analysis_flags_behaviour(tmp_path: Path):
    sample = tmp_path / "suspicious.ps1"
    sample.write_text(
        'powershell -encodedcommand SQBFAFgA\n'
        "vssadmin delete shadows /all /quiet\n"
        "http://evil.example.com/payload.bin\n"
        "schtasks /create /tn Updater /tr calc.exe\n"
        "cmd.exe /c whoami\n",
        encoding="utf-8",
    )
    out = asyncio.run(malware.analyze_sample(str(sample)))
    assert out["threat_score"] > 0
    assert out["verdict"] in ("suspicious", "malicious")
    assert "url" in out["iocs"]
    assert any("نمط سلوكي" in f["title"] for f in out["findings"])


def test_malware_non_pe_is_safe(tmp_path: Path):
    sample = tmp_path / "plain.txt"
    sample.write_text("hello world", encoding="utf-8")
    out = asyncio.run(malware.analyze_sample(str(sample)))
    assert out["pe"] == {}
    assert out["threat_score"] == 0
    assert out["verdict"] == "likely_clean"


def test_vuln_matching():
    matches = vuln.match_product_cves("Apache", "2.4.49")
    assert any(m["cve_id"] == "CVE-2021-41773" for m in matches)
    assert vuln.match_product_cves("Apache", "2.4.58") == []
    assert vuln.lookup("cve-2021-44228")["cvss_score"] == 10.0


def test_fake_data_is_reserved():
    rows = fakedata.generate("people", 25, seed=7)
    assert len(rows) == 25
    for row in rows:
        assert row["_synthetic"] is True
        assert row["email"].endswith(("example.com", "example.org", "example.net", "test.invalid", "demo.example"))
        assert row["phone"].startswith(("+1-555-01", "+44 7700 900", "+966 55 000"))
        assert row["card_number"] in fakedata.TEST_CARDS
    csv_out = fakedata.to_csv(rows)
    assert "_synthetic" in csv_out.splitlines()[0]
    sql_out = fakedata.to_sql(rows, "people")
    assert "CREATE TABLE" in sql_out and "INSERT INTO people" in sql_out


def test_fake_data_deterministic_seed():
    a = fakedata.generate("transactions", 5, seed=42)
    b = fakedata.generate("transactions", 5, seed=42)
    assert a == b


def test_apk_rejects_non_apk(tmp_path: Path):
    bogus = tmp_path / "not-an.apk"
    bogus.write_bytes(b"plain text")
    with pytest.raises(RuntimeError):
        asyncio.run(asyncio.to_thread(__import__("app.engines.android", fromlist=["analyze_apk"]).analyze_apk, str(bogus)))


def test_logcat_analysis_detects_compromise():
    from app.engines import android as android_engine

    logcat = (
        "01-01 10:00:00 I/ActivityManager: Start proc com.evil.pkg\n"
        "01-01 10:00:01 E/SELinux: avc: denied { read } for scontext=u:r:untrusted_app\n"
        "01-01 10:00:02 E/AndroidRuntime: FATAL EXCEPTION: main\n"
        "01-01 10:00:03 W/System: adbd listening on port 5555\n"
        "01-01 10:00:04 D/DexLoader: DexClassLoader loading /data/local/tmp/x.dex\n"
        "01-01 10:00:05 I/Http: http://c2.evil.example.com/gate\n"
    )
    result = android_engine.analyze_logcat(logcat)
    titles = [f["title"] for f in result["findings"]]
    assert result["lines"] == 6
    assert any("root" in t or "SELinux" in t for t in titles)
    assert any("كود ديناميكي" in t for t in titles)
    assert "url" in result["iocs"]
    assert result["risk_score"] > 0
