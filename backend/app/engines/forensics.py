"""Digital forensics engine: hashing, metadata, strings, timeline, custody."""
from __future__ import annotations

import hashlib
import json
import math
import mimetypes
import re
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .base import Finding

Progress = Callable[[int, str], None] | None

MAGIC = {
    b"\x7fELF": "ELF executable",
    b"MZ": "PE / DOS executable",
    b"\x89PNG": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"PK\x03\x04": "ZIP / APK / OOXML archive",
    b"%PDF": "PDF document",
    b"\xd0\xcf\x11\xe0": "OLE2 (MS Office legacy)",
    b"Rar!": "RAR archive",
    b"7z\xbc\xaf": "7-Zip archive",
    b"\x1f\x8b": "GZIP compressed",
    b"SQLite format 3": "SQLite database",
}


def hashes(path: str, chunk: int = 1 << 20) -> dict[str, str]:
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256(), "blake2b": hashlib.blake2b()}
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            for hasher in h.values():
                hasher.update(block)
    return {k: v.hexdigest() for k, v in h.items()}


def entropy_of(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in freq if c), 4)


def sniff_type(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(16)
    for sig, name in MAGIC.items():
        if head.startswith(sig):
            return name
    guess, _ = mimetypes.guess_type(path)
    return guess or "application/octet-stream"


def extract_strings(path: str, min_len: int = 6, limit: int = 4000) -> list[str]:
    if not shutil.which("strings"):
        data = Path(path).read_bytes()
        return [m.decode("utf-8", "replace") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)][:limit]
    proc = subprocess.run(["strings", "-n", str(min_len), path], capture_output=True, text=True, timeout=120)
    return proc.stdout.splitlines()[:limit]


def exif_metadata(path: str) -> dict[str, Any]:
    if not shutil.which("exiftool"):
        return {}
    proc = subprocess.run(["exiftool", "-j", "-G", path], capture_output=True, text=True, timeout=60)
    try:
        data = json.loads(proc.stdout or "[]")
        return data[0] if data else {}
    except json.JSONDecodeError:
        return {}


def analyze_file(path: str, progress: Progress = None) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise RuntimeError("الملف غير موجود")
    if progress:
        progress(20, "حساب البصمات (MD5/SHA1/SHA256/BLAKE2b)")
    digest = hashes(path)
    size = p.stat().st_size
    stat = p.stat()

    if progress:
        progress(45, "استخراج البيانات الوصفية")
    meta = exif_metadata(path)

    if progress:
        progress(65, "استخراج النصوص والمؤشرات")
    strings_sample = extract_strings(path, limit=1200)
    urls = sorted({s for s in strings_sample if re.match(r"^https?://", s)})[:50]
    ips = sorted({m for s in strings_sample for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s)})[:50]

    if progress:
        progress(85, "بناء الخط الزمني")
    timeline = [
        {"event": "modified", "timestamp": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()},
        {"event": "accessed", "timestamp": datetime.fromtimestamp(stat.st_atime, timezone.utc).isoformat()},
        {"event": "created", "timestamp": datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat()},
    ]
    for key in ("EXIF:DateTimeOriginal", "EXIF:CreateDate", "QuickTime:CreateDate", "PDF:CreateDate"):
        if key in meta:
            timeline.append({"event": key, "timestamp": str(meta[key])})

    findings: list[Finding] = []
    ftype = sniff_type(path)
    ent = entropy_of(p.read_bytes()[:8_000_000])

    if size == 0:
        findings.append(Finding(title="ملف فارغ (0 بايت)", severity="low", category="forensics",
                                description="لا يحتوي الملف أي بيانات.", recommendation="تأكد من سلامة الاستخراج.",
                                cvss_score=0.0))
    if ftype.startswith(("ZIP", "RAR", "7-Zip")) and p.suffix.lower() in {".docx", ".xlsx"}:
        pass
    if ent > 7.9 and size > 200_000:
        findings.append(
            Finding(title="إنتروبيا عالية جداً (احتمال تشفير/تعبئة)", severity="medium", category="forensics",
                    description=f"قيمة الإنتروبيا {ent} — البيانات تبدو مضغوطة أو مشفّرة.",
                    evidence=f"entropy={ent} size={size}",
                    recommendation="افحص الملف في بيئة معزولة وحاول تحديد نوع التعبئة.",
                    cvss_score=4.0, cwe_id="CWE-311")
        )
    if p.suffix.lower() in {".zip", ".apk", ".jar"} and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
        suspicious = [n for n in names if n.endswith((".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".hta"))]
        if suspicious:
            findings.append(
                Finding(title="أرشيف يحتوي ملفات قابلة للتنفيذ", severity="high", category="forensics",
                        description="قد يكون أرشيفاً مموّهاً (malicious archive).",
                        evidence="، ".join(suspicious[:8]),
                        recommendation="لا تفك الضغط على جهاز إنتاج؛ استخدم حاوية معزولة وافحص كل ملف.",
                        cvss_score=7.0, cwe_id="CWE-506")
            )

    if progress:
        progress(100, "اكتمل التحليل الجنائي")
    return {
        "filename": p.name,
        "size": size,
        "hashes": digest,
        "file_type": ftype,
        "mime": mimetypes.guess_type(path)[0] or "application/octet-stream",
        "entropy": ent,
        "metadata": meta,
        "strings": strings_sample[:150],
        "urls": urls,
        "ips": ips,
        "timeline": timeline,
        "findings": [f.to_dict() for f in findings],
    }


def build_tree(path: str, max_entries: int = 4000) -> list[dict[str, Any]]:
    root = Path(path)
    entries: list[dict[str, Any]] = []
    for item in root.rglob("*"):
        if len(entries) >= max_entries:
            break
        try:
            st = item.stat()
        except OSError:
            continue
        entries.append(
            {
                "path": str(item.relative_to(root)),
                "type": "dir" if item.is_dir() else "file",
                "size": st.st_size,
                "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
            }
        )
    return entries


def custody_event(action: str, actor: str, note: str = "") -> dict[str, Any]:
    return {
        "at": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "note": note,
    }
