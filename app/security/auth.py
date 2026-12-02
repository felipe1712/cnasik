"""Autenticación institucional, hashing de contraseñas PBKDF2-HMAC-SHA256, tokens de sesión y RBAC (`app/security/auth.py`).

Características de seguridad:
- Cero dependencias externas frágiles: utiliza `hashlib.pbkdf2_hmac` (600,000 iteraciones
  recomendadas por OWASP 2024+) con sal criptográfica `os.urandom(16)` y comparación en
  tiempo constante `hmac.compare_digest`.
- Tokens de sesión firmados con HMAC-SHA256 almacenados en Cookies `HttpOnly` + `SameSite=Lax`.
- Creación automática de datos semilla (usuarios de los 3 roles, configuraciones de API
  cifradas en AES-256-GCM y proyectos de demostración Pre-COSIA) en el arranque inicial.
"""

from __future__ import annotations

import base64
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import os
from typing import Any
import uuid

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.schema import (
    BitacoraAuditoria,
    ComprobacionMes,
    ComprobanteDetalle,
    ConfiguracionSistema,
    EstatusIncidencia,
    EstatusPreCosia,
    IncidenciaGasto,
    Proyecto,
    RolUsuario,
    RubroGasto,
    TipoDocumento,
    TipoIncidencia,
    Usuario,
)

PBKDF2_ITERATIONS = 600_000
SESSION_COOKIE_NAME = "precosia_session"
SESSION_TTL_HOURS = 8


def hash_password(plain_password: str) -> str:
    """Genera hash seguro PBKDF2-HMAC-SHA256 con 600,000 iteraciones (estándar OWASP)."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verifica en tiempo constante una contraseña contra su hash PBKDF2-HMAC-SHA256."""
    try:
        algorithm, iter_str, salt_hex, hash_hex = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt,
            iterations,
        )
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def create_session_token(user: Usuario) -> str:
    """Crea un token firmado con HMAC-SHA256 para la cookie `HttpOnly`."""
    settings = get_settings()
    secret = bytes.fromhex(settings.HMAC_BLIND_INDEX_KEY_HEX)
    exp_ts = int(
        (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).timestamp()
    )
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "rol": user.rol.value,
        "exp": exp_ts,
    }
    payload_b64 = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
        .decode("utf-8")
        .rstrip("=")
    )
    sig = hmac.new(secret, payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def decode_session_token(token: str) -> dict[str, Any] | None:
    """Valida firma y expiración del token de sesión."""
    try:
        payload_b64, sig = token.split(".", 1)
        settings = get_settings()
        secret = bytes.fromhex(settings.HMAC_BLIND_INDEX_KEY_HEX)
        expected_sig = hmac.new(
            secret, payload_b64.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None

        padding = "=" * (-len(payload_b64) % 4)
        payload_bytes = base64.urlsafe_b64decode(payload_b64 + padding)
        data: dict[str, Any] = json.loads(payload_bytes.decode("utf-8"))
        if int(data.get("exp", 0)) < int(datetime.now(timezone.utc).timestamp()):
            return None
        return data
    except Exception:
        return None


def registrar_auditoria(
    db: Session,
    usuario: Usuario | None,
    accion: str,
    modulo: str,
    detalle: str,
    ip_origen: str | None = None,
) -> None:
    """Inserta un evento en la bitácora de auditoría institucional."""
    evento = BitacoraAuditoria(
        usuario_username=usuario.username if usuario else "anonimo",
        rol_usuario=usuario.rol.value if usuario else "SIN_ROL",
        accion=accion,
        modulo=modulo,
        detalle=detalle,
        ip_origen=ip_origen or "127.0.0.1",
        fecha_evento=datetime.utcnow(),
    )
    db.add(evento)
    db.commit()


def get_optional_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> Usuario | None:
    """Obtiene el usuario autenticado desde la cookie HttpOnly o retorna `None`."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    data = decode_session_token(token)
    if not data or "sub" not in data:
        return None
    try:
        user_uuid = uuid.UUID(str(data["sub"]))
    except ValueError:
        return None
    user = db.get(Usuario, user_uuid)
    if user is None or not user.activo:
        return None
    return user


def require_roles(*allowed_roles: RolUsuario):
    """Dependencia FastAPI para restringir endpoints por Rol RBAC."""

    def _checker(
        request: Request,
        user: Usuario | None = Depends(get_optional_current_user),
    ) -> Usuario:
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                headers={"Location": "/login"},
            )
        if allowed_roles and user.rol not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"El rol {user.rol.value} no tiene permisos para acceder a este módulo.",
            )
        return user

    return _checker


def seed_initial_security_and_demo_data(db: Session) -> None:
    """Inicializa usuarios base, parámetros de API cifrados y proyectos muestra si la BD está vacía."""
    existing_admin = db.scalar(select(Usuario).where(Usuario.username == "admin"))
    if existing_admin is not None:
        return

    # 1. Crear usuarios de los 3 roles institucionales
    admin_user = Usuario(
        username="admin",
        email="admin.seguridad@senasica.gob.mx",
        nombre_completo="Ing. Carlos Mendoza (Administrador TI & Seguridad)",
        password_hash=hash_password("AdminPreCosia2026!"),
        rol=RolUsuario.ADMIN_SISTEMA,
        estado_asignado="Nacional",
        activo=True,
    )
    dictaminador_user = Usuario(
        username="dictaminador",
        email="dictamen.pocae@senasica.gob.mx",
        nombre_completo="Lic. Elena Vázquez (Dictaminadora Pre-COSIA Central)",
        password_hash=hash_password("Dictamen2026!"),
        rol=RolUsuario.DICTAMINADOR_CENTRAL,
        estado_asignado="Nacional",
        activo=True,
    )
    auditor_user = Usuario(
        username="auditor.jalisco",
        email="cesavejal@senasica.gob.mx",
        nombre_completo="M.V.Z. Roberto Morales (Auditor Estatal Jalisco)",
        password_hash=hash_password("Auditor2026!"),
        rol=RolUsuario.AUDITOR_ESTATAL,
        estado_asignado="Jalisco",
        activo=True,
    )
    db.add_all([admin_user, dictaminador_user, auditor_user])
    db.flush()

    # 2. Sembrar Configuración de Conectores y API Keys (Cifradas con AES-256-GCM)
    settings = get_settings()
    default_configs = [
        (
            "SHAREPOINT_SITE_ID",
            "SHAREPOINT",
            "Identificador del Sitio Microsoft SharePoint (Repositorio Comprobacion_2026)",
            False,
            settings.SHAREPOINT_SITE_ID,
        ),
        (
            "SHAREPOINT_ROOT_FOLDER",
            "SHAREPOINT",
            "Ruta raíz de carpetas mensuales (/Comprobacion_2026/{Estado}/{Proyecto}/{Mes})",
            False,
            settings.SHAREPOINT_ROOT_FOLDER,
        ),
        (
            "AZURE_TENANT_ID",
            "SHAREPOINT",
            "Directory (Tenant) ID de Microsoft Entra ID para Graph API",
            False,
            settings.AZURE_TENANT_ID,
        ),
        (
            "AZURE_CLIENT_ID",
            "SHAREPOINT",
            "Application (Client) ID registrado para el conector SharePoint",
            False,
            settings.AZURE_CLIENT_ID,
        ),
        (
            "AZURE_CLIENT_SECRET",
            "SHAREPOINT",
            "Secreto de Cliente OAuth2 Microsoft Graph (Almacenado con AES-256-GCM)",
            True,
            "sp-client-secret-pocae-2026-x98f",
        ),
        (
            "AEGIS_GATEWAY_URL",
            "AEGIS_LLM",
            "Endpoint del Proxy Perimetral Aegis para sanitización de PII",
            False,
            settings.AEGIS_GATEWAY_URL,
        ),
        (
            "AEGIS_RATE_LIMIT_PER_MINUTE",
            "AEGIS_LLM",
            "Cuota máxima de peticiones por minuto hacia el motor LLM externo",
            False,
            str(settings.AEGIS_RATE_LIMIT_PER_MINUTE),
        ),
        (
            "GEMINI_MODEL",
            "AEGIS_LLM",
            "Modelo Google Gemini utilizado para estructurar notas simples OCR",
            False,
            settings.GEMINI_MODEL,
        ),
        (
            "GEMINI_API_KEY",
            "AEGIS_LLM",
            "Llave API de Google Gemini 1.5 Flash (Almacenada con AES-256-GCM)",
            True,
            "AIzaSyDemoPreCosiaKey2026_99aB",
        ),
    ]

    for clave, categoria, desc, es_sec, val in default_configs:
        cfg = ConfiguracionSistema(
            clave=clave,
            categoria=categoria,
            descripcion=desc,
            es_secreto=es_sec,
            actualizado_por="admin",
        )
        cfg.set_valor(val, es_secreto=es_sec)
        db.add(cfg)

    # 3. Sembrar 3 Proyectos representativos (VERDE, AMARILLO con nota OCR pendiente, ROJO con incidencias)
    proy_jal = Proyecto(
        clave_proyecto="POCAE-JAL-2026-001",
        nombre="Campaña Nacional contra Moscas de la Fruta y Vigilancia Epidemiológica",
        estado="Jalisco",
        instancia_ejecutora="CESAVEJAL",
        presupuesto_autorizado=Decimal("2450000.00"),
    )
    proy_jal.set_cuenta_bancaria("012320001928374651")

    proy_oax = Proyecto(
        clave_proyecto="POCAE-OAX-2026-004",
        nombre="Brigadas Fitosanitarias en Comunidades Rurales de la Sierra Norte",
        estado="Oaxaca",
        instancia_ejecutora="CESAVEOAX",
        presupuesto_autorizado=Decimal("1180000.00"),
    )
    proy_oax.set_cuenta_bancaria("014610009988776655")

    proy_ver = Proyecto(
        clave_proyecto="POCAE-VER-2026-009",
        nombre="Control de Movilización e Inspección Zoosanitaria Estatal",
        estado="Veracruz",
        instancia_ejecutora="CEFPVER",
        presupuesto_autorizado=Decimal("3120000.00"),
    )
    proy_ver.set_cuenta_bancaria("021840005544332211")

    db.add_all([proy_jal, proy_oax, proy_ver])
    db.flush()

    # Comprobación 1: JALISCO -> VERDE
    comp_jal = ComprobacionMes(
        proyecto_id=proy_jal.id,
        ejercicio=2026,
        mes=3,
        estatus_pre_cosia=EstatusPreCosia.VERDE,
        total_comprobado=Decimal("185400.00"),
        total_polizas=Decimal("185400.00"),
        total_banco=Decimal("185400.00"),
        diferencia_calculada=Decimal("0.00"),
        sharepoint_folder_path="/Comprobacion_2026/Jalisco/POCAE-JAL-2026-001/03",
        ultima_sincronizacion=datetime.utcnow(),
    )
    db.add(comp_jal)
    db.flush()

    det_jal_cfdi = ComprobanteDetalle(
        comprobacion_id=comp_jal.id,
        tipo_documento=TipoDocumento.CFDI_XML,
        uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
        fecha_emision=date(2026, 3, 10),
        subtotal=Decimal("159827.59"),
        iva=Decimal("25572.41"),
        retenciones=Decimal("0.00"),
        total=Decimal("185400.00"),
        rubro_gasto=RubroGasto.MATERIALES,
        pdf_asociado_path="/Comprobacion_2026/Jalisco/POCAE-JAL-2026-001/03/CFDI_Trampas.pdf",
        datos_crudos_json={"totales": {"cuadratura_valida": True}},
    )
    det_jal_cfdi.set_rfc_emisor("IFS1408209A1")

    det_jal_pol = ComprobanteDetalle(
        comprobacion_id=comp_jal.id,
        tipo_documento=TipoDocumento.POLIZA,
        fecha_emision=date(2026, 3, 12),
        subtotal=Decimal("185400.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("185400.00"),
        rubro_gasto=RubroGasto.MATERIALES,
        datos_crudos_json={"referencia": "POL-EGR-2026-031"},
    )
    det_jal_pol.set_rfc_emisor("SEN960701XXX")

    det_jal_bco = ComprobanteDetalle(
        comprobacion_id=comp_jal.id,
        tipo_documento=TipoDocumento.ESTADO_CUENTA,
        fecha_emision=date(2026, 3, 12),
        subtotal=Decimal("185400.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("185400.00"),
        rubro_gasto=RubroGasto.MATERIALES,
        datos_crudos_json={"referencia": "SPEI-BBVA-992831"},
    )
    det_jal_bco.set_rfc_emisor("SEN960701XXX")
    db.add_all([det_jal_cfdi, det_jal_pol, det_jal_bco])

    # Comprobación 2: OAXACA -> AMARILLO (con recibo rural Surya OCR pendiente de confirmación humana)
    comp_oax = ComprobacionMes(
        proyecto_id=proy_oax.id,
        ejercicio=2026,
        mes=3,
        estatus_pre_cosia=EstatusPreCosia.AMARILLO,
        total_comprobado=Decimal("42850.00"),
        total_polizas=Decimal("42850.00"),
        total_banco=Decimal("42850.00"),
        diferencia_calculada=Decimal("0.00"),
        sharepoint_folder_path="/Comprobacion_2026/Oaxaca/POCAE-OAX-2026-004/03",
        ultima_sincronizacion=datetime.utcnow(),
    )
    db.add(comp_oax)
    db.flush()

    det_oax_cfdi = ComprobanteDetalle(
        comprobacion_id=comp_oax.id,
        tipo_documento=TipoDocumento.CFDI_XML,
        uuid_fiscal="881A2300-B12C-49A1-9912-987654321000",
        fecha_emision=date(2026, 3, 8),
        subtotal=Decimal("35344.83"),
        iva=Decimal("5655.17"),
        retenciones=Decimal("0.00"),
        total=Decimal("41000.00"),
        rubro_gasto=RubroGasto.PERSONAL,
        datos_crudos_json={"totales": {"cuadratura_valida": True}},
    )
    det_oax_cfdi.set_rfc_emisor("GODE561231GR8")

    det_oax_ocr = ComprobanteDetalle(
        comprobacion_id=comp_oax.id,
        tipo_documento=TipoDocumento.RECIBO_OCR,
        uuid_fiscal=None,
        fecha_emision=date(2026, 3, 14),
        subtotal=Decimal("1850.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("1850.00"),
        rubro_gasto=RubroGasto.SERVICIOS,
        pdf_asociado_path="/Comprobacion_2026/Oaxaca/POCAE-OAX-2026-004/03/Nota_Viaticos_Ixtlan.jpg",
        datos_crudos_json={
            "rfc": "XAXX010101000",
            "beneficiario": "COMEDOR COMUNITARIO SIERRA JUÁREZ",
            "concepto": "Alimentación brigada fitosanitaria en localidad sin cobertura de internet",
            "requiere_confirmacion_humana": True,
            "confirmado_por_humano": False,
            "justificado_en_comentarios": True,
            "justificacion_viaticos": "Localidad rural de alta marginación sin facturación CFDI (Regla Operativa POCAE 14.2).",
            "motor_ocr": "surya-ocr",
            "pasarela_llm": "aegis->gemini-1.5-flash",
        },
    )
    det_oax_ocr.set_rfc_emisor("XAXX010101000")

    det_oax_pol = ComprobanteDetalle(
        comprobacion_id=comp_oax.id,
        tipo_documento=TipoDocumento.POLIZA,
        fecha_emision=date(2026, 3, 15),
        subtotal=Decimal("42850.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("42850.00"),
        rubro_gasto=RubroGasto.SERVICIOS,
        datos_crudos_json={"referencia": "POL-OAX-0318"},
    )
    det_oax_pol.set_rfc_emisor("SEN960701XXX")

    det_oax_bco = ComprobanteDetalle(
        comprobacion_id=comp_oax.id,
        tipo_documento=TipoDocumento.ESTADO_CUENTA,
        fecha_emision=date(2026, 3, 15),
        subtotal=Decimal("42850.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("42850.00"),
        rubro_gasto=RubroGasto.SERVICIOS,
        datos_crudos_json={"referencia": "CARGO-BANORTE-0092"},
    )
    det_oax_bco.set_rfc_emisor("SEN960701XXX")
    db.add_all([det_oax_cfdi, det_oax_ocr, det_oax_pol, det_oax_bco])

    # Comprobación 3: VERACRUZ -> ROJO (Diferencia de montos y Falta de Póliza)
    comp_ver = ComprobacionMes(
        proyecto_id=proy_ver.id,
        ejercicio=2026,
        mes=3,
        estatus_pre_cosia=EstatusPreCosia.ROJO,
        total_comprobado=Decimal("96500.00"),
        total_polizas=Decimal("0.00"),
        total_banco=Decimal("82000.00"),
        diferencia_calculada=Decimal("96500.00"),
        sharepoint_folder_path="/Comprobacion_2026/Veracruz/POCAE-VER-2026-009/03",
        ultima_sincronizacion=datetime.utcnow(),
    )
    db.add(comp_ver)
    db.flush()

    det_ver_cfdi = ComprobanteDetalle(
        comprobacion_id=comp_ver.id,
        tipo_documento=TipoDocumento.CFDI_XML,
        uuid_fiscal="999C4500-A11B-42C8-8123-112233445566",
        fecha_emision=date(2026, 3, 18),
        subtotal=Decimal("83189.66"),
        iva=Decimal("13310.34"),
        retenciones=Decimal("0.00"),
        total=Decimal("96500.00"),
        rubro_gasto=RubroGasto.MATERIALES,
        datos_crudos_json={"totales": {"cuadratura_valida": True}},
    )
    det_ver_cfdi.set_rfc_emisor("LAB9901018U2")

    det_ver_bco = ComprobanteDetalle(
        comprobacion_id=comp_ver.id,
        tipo_documento=TipoDocumento.ESTADO_CUENTA,
        fecha_emision=date(2026, 3, 19),
        subtotal=Decimal("82000.00"),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal("82000.00"),
        rubro_gasto=RubroGasto.MATERIALES,
        datos_crudos_json={"referencia": "CARGO-SANTANDER-8812"},
    )
    det_ver_bco.set_rfc_emisor("SEN960701XXX")
    db.add_all([det_ver_cfdi, det_ver_bco])

    inc_ver_1 = IncidenciaGasto(
        comprobacion_id=comp_ver.id,
        tipo_incidencia=TipoIncidencia.FALTA_POLIZA,
        descripcion="No se encontraron pólizas contables ni registros de transferencia para amparar los comprobantes del mes.",
        fecha_limite_solventacion=date(2026, 3, 25),
        estatus=EstatusIncidencia.ABIERTA,
    )
    inc_ver_2 = IncidenciaGasto(
        comprobacion_id=comp_ver.id,
        tipo_incidencia=TipoIncidencia.DIFERENCIA_MONTOS,
        descripcion="Descuadre en conciliación tripartita: Comprobado=$96,500.00, Pólizas=$0.00, Banco=$82,000.00.",
        fecha_limite_solventacion=date(2026, 3, 25),
        estatus=EstatusIncidencia.ABIERTA,
    )
    db.add_all([inc_ver_1, inc_ver_2])

    db.add(
        BitacoraAuditoria(
            usuario_username="admin",
            rol_usuario=RolUsuario.ADMIN_SISTEMA.value,
            accion="INICIALIZACION_SISTEMA",
            modulo="SEGURIDAD",
            detalle="Sembrado automático de roles RBAC, configuración AES-256-GCM y expedientes Pre-COSIA.",
            ip_origen="127.0.0.1",
        )
    )
    db.commit()

    # 4. Sincronizar catálogo inicial del SAT y padrón de sancionados Art. 69 y 69-B
    from app.services.sat_blacklist import SATBlacklistService
    from app.services.sat_catalog import SATCatalogService

    SATCatalogService(db).sync_all_excel_files_in_folder()
    SATBlacklistService(db).sync_from_local_csv_folder()
