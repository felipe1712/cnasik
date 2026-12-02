"""Punto de entrada principal FastAPI (`app/main.py`).

Monta:
1. Consola Web Institucional con Bootstrap 5 + Jinja2 + HTMX estilo Nowa (`/`).
2. API REST para integraciones y disparadores (`/api/v1`).
3. Archivos estáticos de la plantilla (`/static`).
4. Sembrado inicial de usuarios RBAC, configuración de llaves AES-256-GCM y expedientes.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router
from app.config import get_settings
from app.database import SessionLocal, init_db
from app.security.auth import seed_initial_security_and_demo_data
from app.web.views import web_router

settings = get_settings()
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Inicializa el esquema de base de datos y los datos semilla RBAC en arranque."""
    init_db()
    with SessionLocal() as db:
        seed_initial_security_and_demo_data(db)
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version="1.1.0",
    description=(
        "Motor auxiliar independiente (100% desacoplado de SISIA) con Consola Web "
        "Institucional Nowa (Bootstrap 5 + HTMX), RBAC, Configuración de Llaves "
        "AES-256-GCM y Conciliación Tripartita Pre-COSIA (POCAE 2026)."
    ),
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    """Inyecta cabeceras de endurecimiento HTTP exigidas por auditorías OWASP ZAP."""
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com; "
        "font-src 'self' https://cdn.jsdelivr.net data:; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    return response


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.include_router(web_router)
app.include_router(api_router, prefix="/api/v1")
