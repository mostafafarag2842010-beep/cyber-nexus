"""Central configuration. All values overridable through environment variables."""
from __future__ import annotations

import os
import secrets
from functools import lru_cache


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


class Settings:
    # --- identity -----------------------------------------------------------
    app_name: str = os.getenv("APP_NAME", "CYBER NEXUS ENTERPRISE")
    version: str = "1.0.0"
    environment: str = os.getenv("ENVIRONMENT", "production")
    api_prefix: str = "/api/v1"

    # --- storage ------------------------------------------------------------
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./cybernexus.db")
    data_dir: str = os.getenv("DATA_DIR", os.path.join(os.getcwd(), "data"))

    # --- crypto / auth ------------------------------------------------------
    secret_key: str = os.getenv("SECRET_KEY", "")
    encryption_key: str = os.getenv("ENCRYPTION_KEY", "")  # Fernet key (urlsafe b64)
    access_token_ttl: int = _int("ACCESS_TOKEN_TTL", 60 * 60 * 8)
    refresh_token_ttl: int = _int("REFRESH_TOKEN_TTL", 60 * 60 * 24 * 14)
    password_min_length: int = _int("PASSWORD_MIN_LENGTH", 12)
    mfa_required_roles: tuple[str, ...] = tuple(
        r for r in os.getenv("MFA_REQUIRED_ROLES", "admin,manager").split(",") if r
    )

    # --- jobs ---------------------------------------------------------------
    redis_url: str = os.getenv("REDIS_URL", "")
    celery_broker_url: str = os.getenv("CELERY_BROKER_URL", os.getenv("REDIS_URL", ""))
    celery_result_backend: str = os.getenv("CELERY_RESULT_BACKEND", os.getenv("REDIS_URL", ""))
    job_workers: int = _int("JOB_WORKERS", 4)

    # --- external engines (optional, auto-detected) -------------------------
    nmap_path: str = os.getenv("NMAP_PATH", "nmap")
    zap_api_url: str = os.getenv("ZAP_API_URL", "")
    zap_api_key: str = os.getenv("ZAP_API_KEY", "")
    mobsf_url: str = os.getenv("MOBSF_URL", "")
    mobsf_api_key: str = os.getenv("MOBSF_API_KEY", "")
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")
    vt_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    malwarebazaar_key: str = os.getenv("MALWAREBAZAAR_API_KEY", "")

    # --- safety -------------------------------------------------------------
    allowed_hosts: tuple[str, ...] = tuple(
        h.strip() for h in os.getenv("ALLOWED_HOSTS", "*").split(",") if h.strip()
    )
    cors_origins: tuple[str, ...] = tuple(
        o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()
    )
    rate_limit_per_minute: int = _int("RATE_LIMIT_PER_MINUTE", 240)
    scan_rate_limit_per_second: float = float(os.getenv("SCAN_RATE_LIMIT_PER_SECOND", "25"))
    max_scan_ports: int = _int("MAX_SCAN_PORTS", 4096)
    scan_connect_timeout: float = float(os.getenv("SCAN_CONNECT_TIMEOUT", "1.2"))
    http_timeout: float = float(os.getenv("HTTP_TIMEOUT", "12"))
    max_upload_mb: int = _int("MAX_UPLOAD_MB", 256)
    require_scope_approval: bool = _bool("REQUIRE_SCOPE_APPROVAL", True)
    http_trust_env: bool = _bool("HTTP_TRUST_ENV", True)

    # --- bootstrap ----------------------------------------------------------
    bootstrap_admin_email: str = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "")
    bootstrap_admin_password: str = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
    demo_mode: bool = _bool("DEMO_MODE", False)

    def __init__(self) -> None:
        if not self.secret_key:
            self.secret_key = self._load_or_create_secret("secret.key", lambda: secrets.token_urlsafe(64))
        if not self.encryption_key:
            from cryptography.fernet import Fernet

            self.encryption_key = self._load_or_create_secret(
                "encryption.key", lambda: Fernet.generate_key().decode()
            )
        os.makedirs(self.data_dir, exist_ok=True)

    def _load_or_create_secret(self, filename: str, factory) -> str:
        path = os.path.join(self.data_dir, filename)
        os.makedirs(self.data_dir, exist_ok=True)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
                if value:
                    return value
        value = factory()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return value

    @property
    def celery_enabled(self) -> bool:
        return bool(self.celery_broker_url)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
