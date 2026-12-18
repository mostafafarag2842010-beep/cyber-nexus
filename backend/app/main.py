"""CYBER NEXUS ENTERPRISE — application entrypoint."""
from __future__ import annotations

import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .routers import auth, dfir, mobile, org, scans, tooling
from .scope import ScopeViolation
from .seed import bootstrap
from .settings import settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    bootstrap()
    yield
    from .runner import shutdown

    shutdown()


app = FastAPI(
    title="CYBER NEXUS ENTERPRISE",
    version=settings.version,
    description=(
        "Enterprise cybersecurity & penetration testing platform.\n\n"
        "كل فحص محكوم بنطاق مصرّح به مسبقاً؛ لا يُنفَّذ أي فحص على هدف غير مسجّل ومصرّح."
    ),
    lifespan=lifespan,
    docs_url=f"{settings.api_prefix}/docs",
    redoc_url=f"{settings.api_prefix}/redoc",
    openapi_url=f"{settings.api_prefix}/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Server-Timing"] = f"app;dur={(time.perf_counter() - started) * 1000:.1f}"
    if request.url.path.startswith(settings.api_prefix):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(ScopeViolation)
async def scope_violation_handler(request: Request, exc: ScopeViolation):
    return JSONResponse(
        status_code=403,
        content={"detail": f"خارج النطاق المصرّح به: {exc.reason}", "reason": exc.reason, "target": exc.detail},
    )


@app.get(f"{settings.api_prefix}/health")
def health():
    return {"status": "ok", "service": settings.app_name, "version": settings.version, "time": time.time()}


@app.get(f"{settings.api_prefix}/info")
def info():
    from .engines import network as net_engine

    return {
        "name": settings.app_name,
        "version": settings.version,
        "environment": settings.environment,
        "capabilities": {
            "nmap_engine": net_engine.nmap_available(),
            "nmap": net_engine.nmap_available(),
            "apktool": bool(__import__("shutil").which("apktool")),
            "adb": bool(__import__("shutil").which("adb")),
            "exiftool": bool(__import__("shutil").which("exiftool")),
            "pdf": bool(__import__("shutil").which("wkhtmltopdf")),
            "celery": settings.celery_enabled,
            "postgres": settings.database_url.startswith("postgresql"),
            "zap": bool(settings.zap_api_url),
            "mobsf": bool(settings.mobsf_url),
            "nvd_key": bool(settings.nvd_api_key),
            "virustotal": bool(settings.vt_api_key),
        },
        "scope_enforcement": settings.require_scope_approval,
        "modules": ["network", "web", "firewall", "connections", "wifi", "android_device",
                    "android_apk", "forensics_file", "malware_sample"],
    }


for module in (auth, org, scans, mobile, dfir, tooling):
    app.include_router(module.router, prefix=settings.api_prefix)

STATIC_DIR = Path(__file__).parent / "static"
if STATIC_DIR.exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        candidate = STATIC_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        index = STATIC_DIR / "index.html"
        if index.exists():
            return FileResponse(index)
        raise JSONResponse(status_code=404, content={"detail": "not found"})  # type: ignore[return-value]


@app.get("/", include_in_schema=False)
def root():
    return {"service": settings.app_name, "version": settings.version, "docs": f"{settings.api_prefix}/docs"}
