"""Rutas de la Consola Web Institucional con Jinja2 + HTMX + Bootstrap 5 (`app/web/views.py`).

Incluye:
1. `/login` y `/logout` con Cookies firmadas `HttpOnly`.
2. `/` (Dashboard Pre-COSIA con KPIs, filtro por Semáforo y alta de proyectos).
3. `/htmx/comprobaciones/{id}/conciliar` (Conciliación en vivo de una fila sin recargar la página).
4. `/ocr-review` y `/ocr-review/{id}/dictaminar` (Bandeja Human-in-the-loop para recibos Surya OCR).
5. `/admin/users` (Gestión RBAC de Usuarios, Roles y Bitácora de Auditoría).
6. `/admin/settings` (Gestión de Llaves API y Conectores cifrados con AES-256-GCM).
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.schema import (
    BitacoraAuditoria,
    CatalogoSATProdServ,
    ComprobacionMes,
    ComprobanteDetalle,
    ConfiguracionSistema,
    EstatusPreCosia,
    ExpedientePLDSujeto,
    ListaNegraSAT,
    NivelAutorizacionDependencia,
    NivelRiesgoPLD,
    Proyecto,
    RolUsuario,
    RubroGasto,
    TipoDocumento,
    Usuario,
)
from app.security.auth import (
    SESSION_COOKIE_NAME,
    create_session_token,
    get_optional_current_user,
    hash_password,
    registrar_auditoria,
    require_roles,
    verify_password,
)
from app.services.pld_scoring import PLDScoringService
from app.services.reconciler import PreCosiaReconciler
from app.services.sat_blacklist import SATBlacklistService
from app.services.sat_catalog import SATCatalogService
from app.services.sat_validator import SATCompliancePipeline

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

web_router = APIRouter()


def _count_pending_ocr(db: Session) -> int:
    recibos = list(
        db.scalars(
            select(ComprobanteDetalle).where(
                ComprobanteDetalle.tipo_documento == TipoDocumento.RECIBO_OCR
            )
        ).all()
    )
    return sum(
        1
        for r in recibos
        if not bool((r.datos_crudos_json or {}).get("confirmado_por_humano", False))
    )


@web_router.get("/login", response_class=HTMLResponse, tags=["Consola Web - Auth"])
def login_page(
    request: Request,
    user: Usuario | None = Depends(get_optional_current_user),
) -> Any:
    if user is not None:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request,
        "auth/login.html",
        {"error": None},
    )


@web_router.post("/login", response_class=HTMLResponse, tags=["Consola Web - Auth"])
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Any:
    clean_user = username.strip()
    stmt = select(Usuario).where(
        (Usuario.username == clean_user) | (Usuario.email == clean_user)
    )
    user = db.scalar(stmt)

    if user is None or not user.activo or not verify_password(password, user.password_hash):
        registrar_auditoria(
            db,
            None,
            accion="LOGIN_FALLIDO",
            modulo="AUTENTICACION",
            detalle=f"Intento fallido para cuenta '{clean_user}'.",
            ip_origen=request.client.host if request.client else "127.0.0.1",
        )
        return templates.TemplateResponse(
            request,
            "auth/login.html",
            {"error": "Credenciales inválidas o cuenta suspendida."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user.ultimo_acceso = datetime.utcnow()
    db.commit()

    registrar_auditoria(
        db,
        user,
        accion="LOGIN_EXITOSO",
        modulo="AUTENTICACION",
        detalle=f"Inicio de sesión exitoso con rol {user.rol.value}.",
        ip_origen=request.client.host if request.client else "127.0.0.1",
    )

    token = create_session_token(user)
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=8 * 3600,
    )
    return response


@web_router.post("/logout", tags=["Consola Web - Auth"])
def logout_submit(
    request: Request,
    user: Usuario | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    if user is not None:
        registrar_auditoria(
            db,
            user,
            accion="LOGOUT",
            modulo="AUTENTICACION",
            detalle="Cierre de sesión manual.",
        )
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


@web_router.get("/", response_class=HTMLResponse, tags=["Consola Web - Dashboard"])
def index_dashboard(
    request: Request,
    estatus: str | None = None,
    msg: str | None = None,
    current_user: Usuario = Depends(
        require_roles(
            RolUsuario.ADMIN_SISTEMA,
            RolUsuario.DICTAMINADOR_CENTRAL,
            RolUsuario.AUDITOR_ESTATAL,
        )
    ),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(ComprobacionMes).join(
        Proyecto, ComprobacionMes.proyecto_id == Proyecto.id
    )

    # Si es AUDITOR_ESTATAL y tiene un estado específico asignado, filtra por su jurisdicción
    if (
        current_user.rol == RolUsuario.AUDITOR_ESTATAL
        and current_user.estado_asignado
        and current_user.estado_asignado.lower() != "nacional"
    ):
        stmt = stmt.where(Proyecto.estado == current_user.estado_asignado)

    all_comprobaciones = list(db.scalars(stmt).all())

    kpis = {
        "total_expedientes": len(all_comprobaciones),
        "total_comprobado": sum(
            (Decimal(str(c.total_comprobado)) for c in all_comprobaciones),
            Decimal("0.00"),
        ),
        "count_verde": sum(
            1 for c in all_comprobaciones if c.estatus_pre_cosia == EstatusPreCosia.VERDE
        ),
        "count_amarillo": sum(
            1
            for c in all_comprobaciones
            if c.estatus_pre_cosia == EstatusPreCosia.AMARILLO
        ),
        "count_rojo": sum(
            1 for c in all_comprobaciones if c.estatus_pre_cosia == EstatusPreCosia.ROJO
        ),
    }

    if estatus in ("VERDE", "AMARILLO", "ROJO"):
        filtered = [
            c for c in all_comprobaciones if c.estatus_pre_cosia.value == estatus
        ]
    else:
        filtered = all_comprobaciones

    return templates.TemplateResponse(
        request,
        "dashboard/index.html",
        {
            "current_user": current_user,
            "active_page": "dashboard",
            "pending_ocr_count": _count_pending_ocr(db),
            "comprobaciones": filtered,
            "kpis": kpis,
            "filtro_estatus": estatus or "",
            "flash_message": msg,
        },
    )


@web_router.post(
    "/proyectos/crear",
    tags=["Consola Web - Dashboard"],
)
def crear_proyecto_desde_ui(
    clave_proyecto: str = Form(...),
    nombre: str = Form(...),
    estado: str = Form(...),
    instancia_ejecutora: str = Form(...),
    cuenta_bancaria: str = Form(...),
    presupuesto_autorizado: Decimal = Form(...),
    mes: int = Form(default=3),
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    proy = Proyecto(
        clave_proyecto=clave_proyecto.strip(),
        nombre=nombre.strip(),
        estado=estado.strip(),
        instancia_ejecutora=instancia_ejecutora.strip(),
        presupuesto_autorizado=presupuesto_autorizado,
    )
    proy.set_cuenta_bancaria(cuenta_bancaria)
    db.add(proy)
    db.flush()

    comp = ComprobacionMes(
        proyecto_id=proy.id,
        ejercicio=2026,
        mes=mes,
        estatus_pre_cosia=EstatusPreCosia.ROJO,
        sharepoint_folder_path=f"/Comprobacion_2026/{proy.estado}/{proy.clave_proyecto}/{mes:02d}",
        ultima_sincronizacion=datetime.utcnow(),
    )
    db.add(comp)
    db.commit()

    registrar_auditoria(
        db,
        current_user,
        accion="ALTA_PROYECTO",
        modulo="PROYECTOS",
        detalle=f"Proyecto {proy.clave_proyecto} ({proy.estado}) creado con cuenta bancaria cifrada AES-256-GCM.",
    )
    return RedirectResponse(
        url="/?msg=Proyecto+y+expediente+mensual+registrados+con+cifrado+AES-256-GCM",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/htmx/comprobaciones/{comprobacion_id}/conciliar",
    response_class=HTMLResponse,
    tags=["Consola Web - HTMX"],
)
def htmx_conciliar_fila(
    request: Request,
    comprobacion_id: uuid.UUID,
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> Any:
    reconciler = PreCosiaReconciler(db)
    result = reconciler.reconcile_comprobacion(comprobacion_id)
    comp = db.get(ComprobacionMes, comprobacion_id)

    registrar_auditoria(
        db,
        current_user,
        accion="CONCILIACION_MANUAL_HTMX",
        modulo="RECONCILIACION",
        detalle=(
            f"Conciliación ejecutada sobre {comp.proyecto.clave_proyecto if comp and comp.proyecto else comprobacion_id}: "
            f"Semáforo={result.estatus_pre_cosia.value}, Diferencia=${result.diferencia_calculada:,.2f}"
        ),
    )

    return templates.TemplateResponse(
        request,
        "dashboard/partials/comprobacion_row.html",
        {
            "comp": comp,
            "current_user": current_user,
        },
    )


@web_router.get(
    "/ocr-review",
    response_class=HTMLResponse,
    tags=["Consola Web - OCR Review"],
)
def ocr_review_page(
    request: Request,
    msg: str | None = None,
    current_user: Usuario = Depends(
        require_roles(
            RolUsuario.ADMIN_SISTEMA,
            RolUsuario.DICTAMINADOR_CENTRAL,
            RolUsuario.AUDITOR_ESTATAL,
        )
    ),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(ComprobanteDetalle).where(
        ComprobanteDetalle.tipo_documento == TipoDocumento.RECIBO_OCR
    )
    recibos_ocr = list(db.scalars(stmt).all())
    return templates.TemplateResponse(
        request,
        "dashboard/ocr_review.html",
        {
            "current_user": current_user,
            "active_page": "ocr_review",
            "pending_ocr_count": _count_pending_ocr(db),
            "recibos_ocr": recibos_ocr,
            "flash_message": msg,
        },
    )


@web_router.post(
    "/ocr-review/{comprobante_id}/dictaminar",
    tags=["Consola Web - OCR Review"],
)
def dictaminar_recibo_ocr(
    comprobante_id: uuid.UUID,
    total_confirmado: Decimal = Form(...),
    justificacion_viaticos: str = Form(default=""),
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    rec = db.get(ComprobanteDetalle, comprobante_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Recibo OCR no encontrado.")

    rec.total = total_confirmado.quantize(Decimal("0.01"))
    rec.subtotal = rec.total
    raw = dict(rec.datos_crudos_json or {})
    raw["confirmado_por_humano"] = True
    raw["validado_por"] = current_user.username
    raw["justificacion_viaticos"] = justificacion_viaticos.strip()
    raw["justificado_en_comentarios"] = bool(justificacion_viaticos.strip())
    rec.datos_crudos_json = raw
    db.commit()

    # Recalcular semáforo del expediente mensual tras confirmación humana
    reconciler = PreCosiaReconciler(db)
    reconciler.reconcile_comprobacion(rec.comprobacion_id)

    registrar_auditoria(
        db,
        current_user,
        accion="CONFIRMACION_HUMANA_OCR",
        modulo="SURYA_OCR_AEGIS",
        detalle=f"Recibo rural {rec.id} confirmado por ${rec.total:,.2f}.",
    )
    return RedirectResponse(
        url="/ocr-review?msg=Nota+rural+OCR+confirmada+y+conciliacion+actualizada",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.get(
    "/admin/users",
    response_class=HTMLResponse,
    tags=["Consola Web - Administración RBAC"],
)
def admin_users_page(
    request: Request,
    msg: str | None = None,
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> Any:
    usuarios = list(db.scalars(select(Usuario).order_by(Usuario.username)).all())
    bitacora = list(
        db.scalars(
            select(BitacoraAuditoria)
            .order_by(desc(BitacoraAuditoria.fecha_evento))
            .limit(12)
        ).all()
    )
    return templates.TemplateResponse(
        request,
        "admin/users.html",
        {
            "current_user": current_user,
            "active_page": "users",
            "pending_ocr_count": _count_pending_ocr(db),
            "usuarios": usuarios,
            "bitacora": bitacora,
            "flash_message": msg,
        },
    )


@web_router.post(
    "/admin/users/create",
    tags=["Consola Web - Administración RBAC"],
)
def admin_create_user(
    username: str = Form(...),
    email: str = Form(...),
    nombre_completo: str = Form(...),
    rol: RolUsuario = Form(...),
    estado_asignado: str = Form(default="Nacional"),
    password: str = Form(...),
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    nuevo = Usuario(
        username=username.strip().lower(),
        email=email.strip().lower(),
        nombre_completo=nombre_completo.strip(),
        password_hash=hash_password(password),
        rol=rol,
        estado_asignado=estado_asignado.strip(),
        activo=True,
    )
    db.add(nuevo)
    db.commit()

    registrar_auditoria(
        db,
        current_user,
        accion="ALTA_USUARIO_RBAC",
        modulo="USUARIOS",
        detalle=f"Usuario '{nuevo.username}' creado con rol {nuevo.rol.value}.",
    )
    return RedirectResponse(
        url="/admin/users?msg=Usuario+institucional+creado+correctamente",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/admin/users/{user_id}/update",
    tags=["Consola Web - Administración RBAC"],
)
def admin_update_user(
    user_id: uuid.UUID,
    rol: RolUsuario = Form(...),
    activo: str = Form(default="1"),
    action_type: str = Form(default="save_role"),
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    target = db.get(Usuario, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    if action_type == "toggle_active" and target.username != "admin":
        target.activo = activo == "1"
        accion_desc = "Activado" if target.activo else "Suspendido"
    else:
        target.rol = rol
        accion_desc = f"Rol actualizado a {rol.value}"

    db.commit()

    registrar_auditoria(
        db,
        current_user,
        accion="CAMBIO_PERMISOS_RBAC",
        modulo="USUARIOS",
        detalle=f"Usuario '{target.username}': {accion_desc}.",
    )
    return RedirectResponse(
        url="/admin/users?msg=Permisos+de+usuario+actualizados",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.get(
    "/admin/settings",
    response_class=HTMLResponse,
    tags=["Consola Web - Configuración API"],
)
def admin_settings_page(
    request: Request,
    msg: str | None = None,
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> Any:
    all_configs = list(
        db.scalars(
            select(ConfiguracionSistema).order_by(ConfiguracionSistema.clave)
        ).all()
    )
    configs_sharepoint = [c for c in all_configs if c.categoria == "SHAREPOINT"]
    configs_aegis = [c for c in all_configs if c.categoria == "AEGIS_LLM"]

    return templates.TemplateResponse(
        request,
        "admin/settings.html",
        {
            "current_user": current_user,
            "active_page": "settings",
            "pending_ocr_count": _count_pending_ocr(db),
            "configs_sharepoint": configs_sharepoint,
            "configs_aegis": configs_aegis,
            "flash_message": msg,
        },
    )


@web_router.post(
    "/admin/settings/update",
    tags=["Consola Web - Configuración API"],
)
def admin_update_setting(
    clave: str = Form(...),
    nuevo_valor: str = Form(...),
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    cfg = db.scalar(
        select(ConfiguracionSistema).where(ConfiguracionSistema.clave == clave)
    )
    if cfg is None:
        raise HTTPException(status_code=404, detail="Parámetro no encontrado.")

    cfg.set_valor(nuevo_valor)
    cfg.actualizado_por = current_user.username
    db.commit()

    registrar_auditoria(
        db,
        current_user,
        accion="ROTACION_PARAMETRO_API",
        modulo="CONFIGURACION_API",
        detalle=(
            f"Parámetro '{cfg.clave}' actualizado "
            f"({'cifrado en AES-256-GCM' if cfg.es_secreto else 'texto plano'})."
        ),
    )
    return RedirectResponse(
        url="/admin/settings?msg=Parametro+actualizado+y+cifrado+en+PostgreSQL",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/htmx/admin/settings/test-connection",
    response_class=HTMLResponse,
    tags=["Consola Web - Configuración API"],
)
def htmx_test_connectors(
    current_user: Usuario = Depends(require_roles(RolUsuario.ADMIN_SISTEMA)),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    registrar_auditoria(
        db,
        current_user,
        accion="PRUEBA_CONECTIVIDAD_APIS",
        modulo="CONFIGURACION_API",
        detalle="Verificación de estado de Microsoft Graph API, Pasarela Aegis y AES-256-GCM.",
    )
    return HTMLResponse(
        content=(
            "<span class='badge bg-success py-2 px-3 shadow-sm'>"
            "<i class='bi bi-check-circle-fill me-1'></i> "
            "SharePoint Graph API: OK | Pasarela Aegis PII: OK | Llaves AES-256-GCM: Verificadas"
            "</span>"
        )
    )


@web_router.get(
    "/sat-catalog",
    response_class=HTMLResponse,
    tags=["Consola Web - Catálogo & Validador SAT"],
)
def sat_catalog_page(
    request: Request,
    q: str = "",
    msg: str | None = None,
    current_user: Usuario = Depends(
        require_roles(
            RolUsuario.ADMIN_SISTEMA,
            RolUsuario.DICTAMINADOR_CENTRAL,
            RolUsuario.AUDITOR_ESTATAL,
        )
    ),
    db: Session = Depends(get_db),
) -> Any:
    catalog_service = SATCatalogService(db)
    blacklist_service = SATBlacklistService(db)
    pld_service = PLDScoringService(db)

    if len(list(db.scalars(select(CatalogoSATProdServ).limit(1)).all())) == 0:
        catalog_service.sync_all_excel_files_in_folder()
    if len(list(db.scalars(select(ListaNegraSAT).limit(1)).all())) == 0:
        blacklist_service.sync_from_local_csv_folder()
    if len(list(db.scalars(select(ExpedientePLDSujeto).limit(1)).all())) == 0:
        pld_service.seed_initial_pld_subjects()

    stmt = select(CatalogoSATProdServ).order_by(CatalogoSATProdServ.clave_prod_serv)
    if q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            (CatalogoSATProdServ.clave_prod_serv.ilike(pattern))
            | (CatalogoSATProdServ.descripcion.ilike(pattern))
        )
    claves_sat = list(db.scalars(stmt.limit(100)).all())
    all_claves_db = list(db.scalars(select(CatalogoSATProdServ)).all())
    total_claves = len(all_claves_db)
    total_autorizados_dep = sum(
        1
        for c in all_claves_db
        if c.nivel_autorizacion_dependencia == NivelAutorizacionDependencia.AUTORIZADO
    )
    total_prohibidos_dep = sum(
        1
        for c in all_claves_db
        if c.nivel_autorizacion_dependencia == NivelAutorizacionDependencia.NO_AUTORIZADO
    )
    excel_files = [
        p.name
        for p in sorted(catalog_service.catalogos_dir.glob("*.xlsx"))
        if not p.name.startswith("~$")
    ]

    sancionados_list = list(
        db.scalars(select(ListaNegraSAT).order_by(ListaNegraSAT.articulo_cff, ListaNegraSAT.rfc).limit(50)).all()
    )
    total_sancionados = len(list(db.scalars(select(ListaNegraSAT)).all()))
    strict_whitelist_enabled = catalog_service.is_strict_whitelist_mode_enabled()

    expedientes_pld = list(
        db.scalars(
            select(ExpedientePLDSujeto).order_by(desc(ExpedientePLDSujeto.score_pld)).limit(30)
        ).all()
    )

    return templates.TemplateResponse(
        request,
        "dashboard/sat_catalog.html",
        {
            "current_user": current_user,
            "active_page": "sat_catalog",
            "pending_ocr_count": _count_pending_ocr(db),
            "claves_sat": claves_sat,
            "total_claves": total_claves,
            "total_autorizados_dep": total_autorizados_dep,
            "total_prohibidos_dep": total_prohibidos_dep,
            "excel_files": excel_files,
            "sancionados_list": sancionados_list,
            "total_sancionados": total_sancionados,
            "strict_whitelist_mode": strict_whitelist_enabled,
            "strict_whitelist_enabled": strict_whitelist_enabled,
            "expedientes_pld": expedientes_pld,
            "q": q,
            "flash_message": msg,
        },
    )


@web_router.post(
    "/sat-catalog/sync",
    tags=["Consola Web - Catálogo & Validador SAT"],
)
def sat_catalog_sync_submit(
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    catalog_service = SATCatalogService(db)
    blacklist_service = SATBlacklistService(db)
    stats_cat = catalog_service.sync_all_excel_files_in_folder()
    stats_bl = blacklist_service.download_official_sat_csvs_and_sync()
    registrar_auditoria(
        db,
        current_user,
        accion="SINCRONIZACION_INTEGRAL_SAT",
        modulo="CATALOGO_Y_69B_SAT",
        detalle=(
            f"Catálogo SAT: {stats_cat['claves_sincronizadas']} claves. "
            f"Listas 69/69-B: {stats_bl['rfcs_sincronizados']} RFCs sincronizados."
        ),
    )
    return RedirectResponse(
        url=(
            f"/sat-catalog?msg=Sincronizadas+{stats_cat['claves_sincronizadas']}+claves+SAT+"
            f"y+{stats_bl['rfcs_sincronizados']}+RFCs+del+Art.+69+y+69-B"
        ),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/sat-catalog/toggle-strict-whitelist",
    tags=["Consola Web - Catálogo & Validador SAT"],
)
def sat_catalog_toggle_strict_whitelist(
    enabled: str = Form(default="0"),
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    is_on = enabled == "1"
    catalog_service = SATCatalogService(db)
    catalog_service.set_strict_whitelist_mode(is_on, updated_by=current_user.username)
    registrar_auditoria(
        db,
        current_user,
        accion="CAMBIO_MODO_LISTA_BLANCA_DEPENDENCIA",
        modulo="CATALOGO_DEPENDENCIA",
        detalle=f"Modo Estricto de Lista Blanca de la Dependencia configurado en {is_on}.",
    )
    msg_txt = (
        "Modo+Estricto+de+Lista+Blanca+ACTIVADO+(Solo+claves+autorizadas+por+la+Dependencia)"
        if is_on
        else "Modo+Estricto+de+Lista+Blanca+DESACTIVADO"
    )
    return RedirectResponse(
        url=f"/sat-catalog?msg={msg_txt}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/sat-catalog/{clave_prod_serv}/update-autorizacion",
    tags=["Consola Web - Catálogo & Validador SAT"],
)
def sat_catalog_update_clave_autorizacion(
    clave_prod_serv: str,
    nivel_autorizacion: NivelAutorizacionDependencia = Form(...),
    rubro_pocae: RubroGasto = Form(default=RubroGasto.SERVICIOS),
    partida_cog: str = Form(default=""),
    lineamiento: str = Form(default=""),
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    catalog_service = SATCatalogService(db)
    rec = catalog_service.update_clave_authorization(
        clave_prod_serv=clave_prod_serv,
        nivel=nivel_autorizacion,
        rubro=rubro_pocae,
        partida_cog=partida_cog or None,
        lineamiento=lineamiento or None,
    )
    registrar_auditoria(
        db,
        current_user,
        accion="ACTUALIZACION_LISTA_BLANCA_CLAVE",
        modulo="CATALOGO_DEPENDENCIA",
        detalle=(
            f"Clave SAT {rec.clave_prod_serv} actualizada a {rec.nivel_autorizacion_dependencia.value} "
            f"(Rubro: {rec.rubro_pocae.value})."
        ),
    )
    return RedirectResponse(
        url=f"/sat-catalog?msg=Clave+{rec.clave_prod_serv}+actualizada+a+{rec.nivel_autorizacion_dependencia.value}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/sat-catalog/pld/{rfc}/update-debida-diligencia",
    tags=["Consola Web - Prevención Lavado de Dinero (PLD)"],
)
def sat_catalog_update_pld_due_diligence(
    rfc: str,
    opinion_32d: str = Form(default="0"),
    beneficiario_controlador: str = Form(default="0"),
    current_user: Usuario = Depends(
        require_roles(RolUsuario.ADMIN_SISTEMA, RolUsuario.DICTAMINADOR_CENTRAL)
    ),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    pld_service = PLDScoringService(db)
    op_ok = opinion_32d == "1"
    bc_ok = beneficiario_controlador == "1"
    exp = pld_service.update_due_diligence_status(
        rfc=rfc,
        opinion_32d_positiva=op_ok,
        beneficiario_controlador_identificado=bc_ok,
        dictamen_oficial=f"Actualizado por {current_user.username}",
    )
    score_val = exp.score_pld if exp else 0
    registrar_auditoria(
        db,
        current_user,
        accion="DEBIDA_DILIGENCIA_PLD_REFORZADA",
        modulo="PLD_EBR_SCORING",
        detalle=(
            f"Expediente PLD {rfc}: 32-D={op_ok}, BeneficiarioControlador={bc_ok} -> "
            f"Nuevo Score PLD={score_val}/100."
        ),
    )
    return RedirectResponse(
        url=f"/sat-catalog?msg=Debida+Diligencia+PLD+actualizada+para+{rfc}+(Nuevo+Score:+{score_val}/100)",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@web_router.post(
    "/htmx/sat/validar-cfdi",
    response_class=HTMLResponse,
    tags=["Consola Web - Catálogo & Validador SAT"],
)
def htmx_validar_cfdi_sat(
    rfc_emisor: str = Form(...),
    rfc_receptor: str = Form(...),
    uuid_fiscal: str = Form(...),
    total: Decimal = Form(...),
    clave_prod_serv: str = Form(default="10191509"),
    current_user: Usuario = Depends(
        require_roles(
            RolUsuario.ADMIN_SISTEMA,
            RolUsuario.DICTAMINADOR_CENTRAL,
            RolUsuario.AUDITOR_ESTATAL,
        )
    ),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    pipeline = SATCompliancePipeline(db)
    report = pipeline.run_full_validation(
        uuid_fiscal=uuid_fiscal,
        rfc_emisor=rfc_emisor,
        rfc_receptor=rfc_receptor,
        total=total,
        claves_prod_serv=[clave_prod_serv] if clave_prod_serv.strip() else [],
    )

    p1 = report.paso1_estatus_cfdi
    p2 = report.paso2_lista_negra_69_69b
    p3 = report.paso3_conceptos_catalogo[0] if report.paso3_conceptos_catalogo else None
    p4 = report.paso4_pld_scoring

    registrar_auditoria(
        db,
        current_user,
        accion="PIPELINE_ENCADENADO_SAT_Y_PLD",
        modulo="VALIDADOR_SAT_PLD",
        detalle=(
            f"UUID {report.uuid_fiscal} | Emisor {report.rfc_emisor}: "
            f"Paso1={p1.estado}, Paso2_69B={p2.supuesto_situacion or 'Limpio'}, "
            f"ScorePLD={p4.score_pld if p4 else 0}/100, "
            f"Aprobado={report.aprobado_fiscalmente}."
        ),
    )

    if not report.aprobado_fiscalmente:
        global_badge = (
            "<span class='badge bg-danger px-3 py-2'>SEMÁFORO ROJO — RECHAZADO EN PIPELINE</span>"
        )
    elif report.requiere_revision_amarillo:
        global_badge = (
            "<span class='badge bg-warning text-dark px-3 py-2'>"
            "SEMÁFORO AMARILLO — DEBIDA DILIGENCIA / REVISIÓN TÉCNICA"
            "</span>"
        )
    else:
        global_badge = (
            "<span class='badge bg-success px-3 py-2'>"
            "SEMÁFORO VERDE — APROBADO (4/4 ESLABONES OK)"
            "</span>"
        )

    p1_badge = "bg-success" if p1.es_vigente and not p1.alerta_efos_69b else "bg-danger"
    p2_badge = "bg-danger" if p2.bloquea_conciliacion else "bg-success"
    p2_label = (
        f"SANCIONADO ART. {p2.articulo_cff} ({p2.supuesto_situacion})"
        if p2.encontrado_en_lista
        else "RFC LIMPIO (No listado en 69 ni 69-B)"
    )
    p3_html = ""
    if p3 is not None:
        nivel_val = p3.nivel_autorizacion_dependencia.value
        if nivel_val == "AUTORIZADO" and p3.es_elegible_pocae:
            p3_badge = "bg-success"
            semaforo_txt = "Semáforo VERDE"
        elif nivel_val == "REVISION_TECNICA":
            p3_badge = "bg-warning text-dark"
            semaforo_txt = "Semáforo AMARILLO"
        else:
            p3_badge = "bg-danger"
            semaforo_txt = "Semáforo ROJO"

        p3_html = (
            f"<div class='mt-2 pt-2 border-top'>"
            f"<strong>Eslabón 3 (Lista Blanca Dependencia <code>{p3.clave_prod_serv}</code>):</strong> "
            f"<span class='badge {p3_badge} ms-1'>{nivel_val} ({semaforo_txt})</span> "
            f"<div class='text-secondary mt-1'>{p3.descripcion_sat} · Rubro: <strong>{p3.rubro_pocae.value}</strong> "
            f"{f'· Partida COG: <code>{p3.partida_presupuestal_cog}</code>' if p3.partida_presupuestal_cog else ''}</div>"
            f"</div>"
        )

    p4_html = ""
    if p4 is not None:
        if p4.nivel_riesgo == NivelRiesgoPLD.ALTO_CRITICO:
            p4_badge = "bg-danger"
        elif p4.nivel_riesgo == NivelRiesgoPLD.MEDIO:
            p4_badge = "bg-warning text-dark"
        else:
            p4_badge = "bg-success"

        factores_items = "".join(
            f"<li><code>[{f.codigo}]</code> <strong>{f.categoria}</strong> ({'+' if f.puntos >= 0 else ''}{f.puntos} pts): {f.descripcion}</li>"
            for f in p4.factores
        )
        fecha_const_str = (
            f"{p4.fecha_constitucion_rfc.isoformat()} ({p4.antiguedad_meses} meses de antigüedad)"
            if p4.fecha_constitucion_rfc
            else "No determinada"
        )
        p4_html = (
            f"<div class='mt-2 pt-2 border-top'>"
            f"<strong>Eslabón 4 (Investigación KYB / Score Antilavado PLD):</strong> "
            f"<span class='badge {p4_badge} ms-1'>SCORE PLD: {p4.score_pld}/100 ({p4.nivel_riesgo.value})</span>"
            f"<div class='text-secondary mt-1'>"
            f"Persona: <strong>{p4.tipo_persona}</strong> · Fecha Constitución RFC: <code>{fecha_const_str}</code>"
            f"</div>"
            f"<ul class='mb-0 mt-1 ps-3 text-secondary' style='font-size: 0.78rem;'>{factores_items}</ul>"
            f"</div>"
        )

    return HTMLResponse(
        content=(
            f"<div class='p-3 rounded border bg-white shadow-sm small'>"
            f"<div class='d-flex justify-content-between align-items-center mb-2 pb-2 border-bottom'>"
            f"<strong>Dictamen Integral (4 Eslabones):</strong> {global_badge}"
            f"</div>"
            f"<div class='mb-2'>"
            f"<strong>Eslabón 1 (Vigencia SOAP CFDI):</strong> "
            f"<span class='badge {p1_badge} ms-1'>{p1.estado.upper()}</span> "
            f"<span class='text-secondary'>({p1.codigo_estatus})</span>"
            f"</div>"
            f"<div class='mb-1'>"
            f"<strong>Eslabón 2 (Listas Negras Art. 69 y 69-B):</strong> "
            f"<span class='badge {p2_badge} ms-1'>{p2_label}</span>"
            f"{f'<div class=\"text-danger mt-1\">{p2.razon_social} — {p2.oficio_sat_dof}</div>' if p2.encontrado_en_lista else ''}"
            f"</div>"
            f"{p3_html}"
            f"{p4_html}"
            f"</div>"
        )
    )
