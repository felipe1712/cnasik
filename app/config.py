"""Configuración centralizada y validada del sistema Pre-COSIA (POCAE 2026).

Nota de arquitectura: Este sistema está 100% desacoplado de SISIA. No contiene
ni admite variables de conexión hacia sistemas internos de SISIA.
"""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuración del entorno de ejecución validada con Pydantic v2."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # General
    APP_ENV: str = Field(default="development")
    APP_NAME: str = Field(
        default="Asistente Automatizado de Conciliación de Gasto y Dictamen Pre-COSIA (POCAE 2026)"
    )
    LOG_LEVEL: str = Field(default="INFO")

    # PostgreSQL 16 + pgvector
    DATABASE_URL: str = Field(
        default="sqlite:///./precosia_local.db",
        description="URI de conexión SQLAlchemy (PostgreSQL en producción, SQLite permitido en pruebas unitarias)",
    )

    # Redis & Celery
    REDIS_URL: str = Field(default="redis://localhost:6379/0")
    CELERY_BROKER_URL: str = Field(default="redis://localhost:6379/0")
    CELERY_RESULT_BACKEND: str = Field(default="redis://localhost:6379/1")

    # Seguridad Criptográfica Institucional (AES-256-GCM + HMAC-SHA256 Blind Index)
    AES_MASTER_KEY_HEX: str = Field(
        default="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        min_length=64,
        max_length=64,
    )
    HMAC_BLIND_INDEX_KEY_HEX: str = Field(
        default="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        min_length=64,
        max_length=64,
    )

    # Microsoft SharePoint (Graph API)
    AZURE_TENANT_ID: str = Field(default="00000000-0000-0000-0000-000000000000")
    AZURE_CLIENT_ID: str = Field(default="00000000-0000-0000-0000-000000000000")
    AZURE_CLIENT_SECRET: str = Field(default="mock-secret")
    SHAREPOINT_SITE_ID: str = Field(default="mock-site-id")
    SHAREPOINT_DRIVE_ID: str = Field(default="mock-drive-id")
    SHAREPOINT_ROOT_FOLDER: str = Field(default="/Comprobacion_2026")

    # Pasarela Aegis & Google Gemini 1.5 Flash (Solo para Recibos/Notas No Timbrados)
    AEGIS_GATEWAY_URL: str = Field(default="http://aegis-proxy:8080/v1/sanitize-and-forward")
    GEMINI_API_KEY: str = Field(default="mock-gemini-key")
    GEMINI_MODEL: str = Field(default="gemini-1.5-flash")
    AEGIS_RATE_LIMIT_PER_MINUTE: int = Field(default=30, ge=1, le=300)


@lru_cache
def get_settings() -> Settings:
    """Retorna instancia singleton de configuración."""
    return Settings()
