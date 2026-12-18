"""Synthetic (clearly-fake) test data generator.

Every value is drawn from identifier ranges reserved for documentation/testing
(RFC 2606, RFC 5737, ITU 555-01xx, Ofcom 07700 900xxx, IETF example IBAN,
publicly documented test card numbers). Each record carries ``_synthetic: true``
so it can never be mistaken for real customer data.
"""
from __future__ import annotations

import csv
import io
import json
import random
import string
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

FIRST_NAMES_AR = ["محمد", "أحمد", "خالد", "سارة", "ليان", "نورة", "عبدالله", "فاطمة", "يوسف", "مريم", "عمر", "هند"]
FIRST_NAMES_EN = ["Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Sam", "Noor", "Omar", "Lina", "Adam", "Maya"]
LAST_NAMES_AR = ["العتيبي", "القحطاني", "الحربي", "الشمري", "الأنصاري", "المصري", "الزهراني", "الغامدي"]
LAST_NAMES_EN = ["Testman", "Sampleton", "Fakerson", "Demoson", "Placeholder", "Mockley", "Examplé", "Dummyson"]
CITIES = ["Riyadh", "Jeddah", "Dubai", "Doha", "Cairo", "Amman", "Casablanca", "Tunis", "Kuwait City", "Manama"]
STREETS = ["Test Street", "Example Avenue", "Placeholder Road", "Demo Boulevard", "Sample Lane", "Fiction Drive"]
DEPARTMENTS = ["Engineering", "Finance", "Operations", "HR", "Security", "Marketing", "Support", "Legal"]
ROLES = ["Analyst", "Engineer", "Manager", "Director", "Specialist", "Coordinator", "Consultant", "Intern"]
DOMAINS = ["example.com", "example.org", "example.net", "test.invalid", "demo.example"]
TLDS = ["example.com", "example.org", "example.net"]
TEST_IPS = ["192.0.2.%d", "198.51.100.%d", "203.0.113.%d"]
TEST_CARDS = ["4111111111111111", "5555555555554444", "378282246310005", "6011111111111117"]
TEST_IBANS = ["GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606"]
PRODUCTS = ["Widget Pro", "Gadget X", "Service Plan A", "License Basic", "Sensor Kit", "Adapter Plus"]
COMPANY_SUFFIX = ["Testing Ltd", "Demo LLC", "Sample Co", "Placeholder Inc", "Fictional Group"]


def _rng(seed: int | None) -> random.Random:
    return random.Random(seed) if seed is not None else random.Random()


def _id(prefix: str, n: int, width: int = 6) -> str:
    return f"{prefix}-{n:0{width}d}"


def _phone(rng: random.Random, locale: str = "us") -> str:
    if locale == "uk":
        return f"+44 7700 900{rng.randint(100, 999)}"
    if locale == "sa":
        return f"+966 55 000 {rng.randint(1000, 9999)}"  # documentation-style block
    return f"+1-555-01{rng.randint(0, 99):02d}"


def _ip(rng: random.Random) -> str:
    return rng.choice(TEST_IPS) % rng.randint(1, 254)


def _email(rng: random.Random, first: str, last: str) -> str:
    clean = lambda s: "".join(c for c in s.lower().replace(" ", ".") if c in string.ascii_lowercase + ".")
    return f"{clean(first)}.{clean(last)}{rng.randint(1, 99)}@{rng.choice(DOMAINS)}"


def person(rng: random.Random, n: int, locale: str = "mixed") -> dict[str, Any]:
    use_ar = locale == "ar" or (locale == "mixed" and rng.random() < 0.4)
    first = rng.choice(FIRST_NAMES_AR if use_ar else FIRST_NAMES_EN)
    last = rng.choice(LAST_NAMES_AR if use_ar else LAST_NAMES_EN)
    return {
        "_synthetic": True,
        "record_id": _id("PERSON", n),
        "full_name": f"{first} {last}",
        "first_name": first,
        "last_name": last,
        "email": _email(rng, rng.choice(FIRST_NAMES_EN), last if not use_ar else rng.choice(LAST_NAMES_EN)),
        "phone": _phone(rng, rng.choice(["us", "uk", "sa"])),
        "job_title": rng.choice(ROLES),
        "department": rng.choice(DEPARTMENTS),
        "company": f"{rng.choice(['Acme', 'Globex', 'Initech', 'Umbrella', 'Hooli'])} {rng.choice(COMPANY_SUFFIX)}",
        "address": f"{rng.randint(1, 999)} {rng.choice(STREETS)}, {rng.choice(CITIES)}",
        "national_id": f"TEST-{rng.randint(100000000, 999999999)}",
        "iban": rng.choice(TEST_IBANS),
        "card_number": rng.choice(TEST_CARDS),
        "date_of_birth": (datetime(1970, 1, 1) + timedelta(days=rng.randint(0, 12000))).date().isoformat(),
        "employee_id": _id("EMP", n, 5),
        "created_at": (datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(days=rng.randint(0, 700))).isoformat(),
    }


def company(rng: random.Random, n: int) -> dict[str, Any]:
    name = f"{rng.choice(['Acme', 'Globex', 'Initech', 'Umbrella', 'Hooli', 'Vertex', 'Northwind'])} {rng.choice(COMPANY_SUFFIX)}"
    return {
        "_synthetic": True,
        "record_id": _id("COMP", n),
        "name": name,
        "registration_number": f"TEST-CR-{rng.randint(100000, 999999)}",
        "tax_id": f"TEST-VAT-{rng.randint(10000000, 99999999)}",
        "industry": rng.choice(["Technology", "Finance", "Healthcare", "Retail", "Logistics", "Education"]),
        "email": f"info{n}@{rng.choice(TLDS)}",
        "phone": _phone(rng),
        "address": f"{rng.randint(1, 999)} {rng.choice(STREETS)}, {rng.choice(CITIES)}",
        "employees": rng.randint(5, 5000),
        "website": f"https://{rng.choice(['acme', 'globex', 'initech'])}{n}.example.com",
        "founded": rng.randint(1980, 2024),
    }


def transaction(rng: random.Random, n: int) -> dict[str, Any]:
    return {
        "_synthetic": True,
        "record_id": _id("TXN", n),
        "reference": f"TEST-TXN-{rng.randint(10**9, 10**10 - 1)}",
        "amount": round(rng.uniform(5, 5000), 2),
        "currency": rng.choice(["USD", "EUR", "SAR", "AED", "GBP"]),
        "status": rng.choice(["completed", "pending", "failed", "refunded"]),
        "payment_method": rng.choice(["test_card", "bank_transfer", "wallet", "cash"]),
        "card_last4": rng.choice(TEST_CARDS)[-4:],
        "merchant": f"{rng.choice(['Acme', 'Globex', 'Initech'])} {rng.choice(COMPANY_SUFFIX)}",
        "customer_id": _id("CUST", rng.randint(1, 500), 5),
        "ip_address": _ip(rng),
        "created_at": (datetime(2024, 6, 1, tzinfo=timezone.utc) + timedelta(minutes=rng.randint(0, 400000))).isoformat(),
        "risk_flag": rng.choice(["none", "none", "none", "review"]),
    }


def api_payload(rng: random.Random, n: int) -> dict[str, Any]:
    return {
        "_synthetic": True,
        "id": f"test_{rng.randint(10**8, 10**9)}",
        "object": "test_object",
        "created": int(datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp()) + rng.randint(0, 30_000_000),
        "livemode": False,
        "status": rng.choice(["active", "inactive", "pending"]),
        "customer": {"id": _id("CUST", n, 5), "email": f"user{n}@example.com", "name": rng.choice(FIRST_NAMES_EN) + " " + rng.choice(LAST_NAMES_EN)},
        "metadata": {"environment": "sandbox", "synthetic": "true"},
        "amount": rng.randint(100, 100000),
        "currency": "usd",
    }


def health_record(rng: random.Random, n: int) -> dict[str, Any]:
    return {
        "_synthetic": True,
        "record_id": _id("MED", n),
        "patient_name": f"{rng.choice(FIRST_NAMES_EN)} {rng.choice(LAST_NAMES_EN)}",
        "mrn": f"TEST-MRN-{rng.randint(1000000, 9999999)}",
        "date_of_birth": (datetime(1950, 1, 1) + timedelta(days=rng.randint(0, 20000))).date().isoformat(),
        "diagnosis_code": f"TEST-ICD-{rng.randint(100, 999)}",
        "visit_date": (datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(days=rng.randint(0, 500))).date().isoformat(),
        "provider": f"Dr. {rng.choice(FIRST_NAMES_EN)} {rng.choice(LAST_NAMES_EN)}",
        "notes": "Synthetic record generated for testing — not a real patient.",
    }


GENERATORS = {
    "people": person,
    "customers": person,
    "companies": company,
    "transactions": transaction,
    "api_payloads": api_payload,
    "health_records": health_record,
}


def generate(dataset: str, count: int, seed: int | None = None, locale: str = "mixed") -> list[dict[str, Any]]:
    rng = _rng(seed)
    count = max(1, min(int(count), 100_000))
    if dataset not in GENERATORS:
        raise ValueError(f"نوع بيانات غير مدعوم: {dataset}")
    if dataset in ("people", "customers"):
        return [person(rng, i + 1, locale) for i in range(count)]
    return [GENERATORS[dataset](rng, i + 1) for i in range(count)]


def to_csv(rows: Iterable[dict[str, Any]]) -> str:
    rows = list(rows)
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    for row in rows:
        flat = {k: (json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v) for k, v in row.items()}
        writer.writerow(flat)
    return buf.getvalue()


def to_sql(rows: Iterable[dict[str, Any]], table: str = "synthetic_records") -> str:
    rows = list(rows)
    if not rows:
        return ""
    safe_table = "".join(c for c in table if c.isalnum() or c == "_") or "synthetic_records"
    cols = list(rows[0].keys())
    statements = [f"-- SYNTHETIC TEST DATA — generated by CYBER NEXUS; not production data",
                  f"CREATE TABLE IF NOT EXISTS {safe_table} (" + ", ".join(f'"{c}" TEXT' for c in cols) + ");"]
    for row in rows:
        values = []
        for c in cols:
            v = row[c]
            if isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False)
            if v is None:
                values.append("NULL")
            else:
                values.append("'" + str(v).replace("'", "''") + "'")
        statements.append(f"INSERT INTO {safe_table} ({', '.join(chr(34)+c+chr(34) for c in cols)}) VALUES ({', '.join(values)});")
    return "\n".join(statements)


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "records": len(rows),
        "fields": list(rows[0].keys()) if rows else [],
        "synthetic": True,
        "notice": "بيانات اختبار اصطناعية بالكامل — نطاقات محجوزة رسمياً (RFC 2606/5737, 555-01xx).",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
