"""Endpoints de monitoreo, ingesta de comprobantes, disparadores manuales y reportes (`app/api/routes.py`).

Seguridad SAST/DAST aplicada:
- Consultas SQL parametrizadas mediante SQLAlchemy 2.0 ORM.
- Salidas HTML escapadas contra XSS (`html.escape`) y cabeceras HTTP seguras.
- Parseo XML exclusivamente mediante `CFDI40Parser` (`defusedxml`).
"""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
import html
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.schema import (
    ComprobacionMes,
    ComprobanteDetalle,
    Proyecto,
    RubroGasto,
    TipoDocumento,
)
from app.security.encryption import generate_blind_index
from app.services.cfdi_parser import CFDI40Parser, CFDIParseError
from app.services.receipt_extractor import ReceiptExtractorService
from app.services.reconciler import PreCosiaReconciler
from app.services.report_generator import ReportGeneratorService

router = APIRouter()


class ProyectoCreateRequest(BaseModel):
    clave_proyecto: str = Field(..., min_length=2, max_length=100)
    nombre: str = Field(..., min_length=3)
    estado: str = Field(..., min_length=2, max_length=50)
    instancia_ejecutora: str = Field(..., min_length=3, max_length=150)
    cuenta_bancaria: str = Field(..., min_length=10, max_length=25)
    presupuesto_autorizado: Decimal = Field(..., ge=Decimal("0.00"))


class ComprobacionCreateRequest(BaseModel):
    proyecto_id: uuid.UUID
    ejercicio: int = Field(default=2026, ge=2024, le=2030)
    mes: int = Field(..., ge=1, le=12)
    sharepoint_folder_path: str = Field(
        default="/Comprobacion_2026/Estado/Proyecto/01"
    )


class CFDIIngestRequest(BaseModel):
    xml_content: str = Field(..., description="Contenido XML del CFDI 4.0")
    pdf_asociado_path: str | None = None


class ReceiptOCRIngestRequest(BaseModel):
    ocr_text_content: str = Field(..., description="Texto extraído o contenido del recibo")
    justificacion_comentarios: str | None = Field(
        default=None,
        description="Justificación formal en comentarios para viáticos rurales",
    )
    pdf_asociado_path: str | None = None


class FinancialRecordIngestRequest(BaseModel):
    tipo_documento: TipoDocumento = Field(
        ..., description="Debe ser POLIZA o ESTADO_CUENTA"
    )
    rfc_emisor: str = Field(default="SEN960701XXX")
    fecha_emision: date = Field(default_factory=date.today)
    total: Decimal = Field(..., ge=Decimal("0.00"))
    referencia: str = Field(default="TRANSFERENCIA SPEI")


@router.get("/health", tags=["Monitoreo"])
def health_check() -> dict[str, str]:
    """Verifica el estado de salud del motor Pre-COSIA (100% desacoplado de SISIA)."""
    return {
        "status": "healthy",
        "service": "Pre-COSIA POCAE 2026 Engine",
        "sisia_coupling": "none (100% decoupled)",
    }


@router.get("/dashboard", response_class=HTMLResponse, tags=["UI Ligera HTMX"])
def dashboard_htmx(db: Session = Depends(get_db)) -> HTMLResponse:
    """Tablero ligero HTML/HTMX con escape estricto anti-XSS."""
    comprobaciones = list(db.scalars(select(ComprobacionMes)).all())
    rows_html = []
    for comp in comprobaciones:
        proy = comp.proyecto
        clave = html.escape(proy.clave_proyecto if proy else "N/A")
        estado = html.escape(proy.estado if proy else "N/A")
        semaforo = html.escape(comp.estatus_pre_cosia.value)
        badge_color = {
            "VERDE": "#2e7d32",
            "AMARILLO": "#f9a825",
            "ROJO": "#c62828",
        }.get(semaforo, "#616161")

        rows_html.append(
            f"<tr>"
            f"<td>{clave}</td>"
            f"<td>{estado}</td>"
            f"<td>{comp.mes:02d}/{comp.ejercicio}</td>"
            f"<td>${comp.total_comprobado:,.2f}</td>"
            f"<td>${comp.total_polizas:,.2f}</td>"
            f"<td>${comp.total_banco:,.2f}</td>"
            f"<td>${comp.diferencia_calculada:,.2f}</td>"
            f"<td><span style='background:{badge_color};color:#fff;padding:4px 8px;border-radius:4px;font-weight:bold;'>{semaforo}</span></td>"
            f"</tr>"
        )

    table_body = "".join(rows_html) or "<tr><td colspan='8'>Sin comprobaciones registradas.</td></tr>"
    content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8"/>
    <title>Monitor Pre-COSIA (POCAE 2026)</title>
    <style>
        body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #f8f9fa; color: #212529; }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; }}
        th, td {{ border: 1px solid #dee2e6; padding: 0.75rem; text-align: left; }}
        th {{ background: #1f4e78; color: #fff; }}
    </style>
</head>
<body>
    <h1>Asistente Automatizado de Conciliación de Gasto y Dictamen Pre-COSIA (POCAE 2026)</h1>
    <p>Motor independiente desacoplado de SISIA | Cifrado AES-256-GCM + Blind Index HMAC-SHA256</p>
    <table>
        <thead>
            <tr>
                <th>Clave Proyecto</th>
                <th>Estado</th>
                <th>Periodo</th>
                <th>Total Comprobado</th>
                <th>Total Pólizas</th>
                <th>Total Banco</th>
                <th>Diferencia</th>
                <th>Semáforo Pre-COSIA</th>
            </tr>
        </thead>
        <tbody>{table_body}</tbody>
    </table>
</body>
</html>"""
    return HTMLResponse(content=content)


@router.post(
    "/proyectos",
    status_code=status.HTTP_201_CREATED,
    tags=["Proyectos"],
)
def crear_proyecto(
    payload: ProyectoCreateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Registra un proyecto estatal cifrando su cuenta bancaria con AES-256-GCM."""
    proy = Proyecto(
        clave_proyecto=payload.clave_proyecto.strip(),
        nombre=payload.nombre.strip(),
        estado=payload.estado.strip(),
        instancia_ejecutora=payload.instancia_ejecutora.strip(),
        presupuesto_autorizado=payload.presupuesto_autorizado,
    )
    proy.set_cuenta_bancaria(payload.cuenta_bancaria)
    db.add(proy)
    db.commit()
    db.refresh(proy)
    return {
        "id": str(proy.id),
        "clave_proyecto": proy.clave_proyecto,
        "estado": proy.estado,
        "cuenta_bancaria_bindex": proy.cuenta_bancaria_bindex,
        "presupuesto_autorizado": str(proy.presupuesto_autorizado),
    }


@router.get("/proyectos/buscar-por-cuenta", tags=["Proyectos"])
def buscar_proyecto_por_cuenta_blind_index(
    cuenta_bancaria: str,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Realiza búsqueda exacta sobre la columna cifrada usando el Blind Index HMAC-SHA256."""
    bindex = generate_blind_index(cuenta_bancaria)
    stmt = select(Proyecto).where(Proyecto.cuenta_bancaria_bindex == bindex)
    proyectos = list(db.scalars(stmt).all())
    return [
        {
            "id": str(p.id),
            "clave_proyecto": p.clave_proyecto,
            "estado": p.estado,
            "cuenta_bancaria_bindex": p.cuenta_bancaria_bindex,
        }
        for p in proyectos
    ]


@router.post(
    "/comprobaciones",
    status_code=status.HTTP_201_CREATED,
    tags=["Comprobaciones Mensuales"],
)
def crear_comprobacion_mes(
    payload: ComprobacionCreateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Abre un expediente mensual de comprobación vinculado a una carpeta de SharePoint."""
    proy = db.get(Proyecto, payload.proyecto_id)
    if proy is None:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado.")

    comp = ComprobacionMes(
        proyecto_id=proy.id,
        ejercicio=payload.ejercicio,
        mes=payload.mes,
        sharepoint_folder_path=payload.sharepoint_folder_path,
        ultima_sincronizacion=datetime.utcnow(),
    )
    db.add(comp)
    db.commit()
    db.refresh(comp)
    return {
        "id": str(comp.id),
        "proyecto_id": str(comp.proyecto_id),
        "ejercicio": comp.ejercicio,
        "mes": comp.mes,
        "estatus_pre_cosia": comp.estatus_pre_cosia.value,
    }


@router.post(
    "/comprobaciones/{comprobacion_id}/cfdi",
    status_code=status.HTTP_201_CREATED,
    tags=["Ingesta Documental"],
)
def ingestar_cfdi_xml(
    comprobacion_id: uuid.UUID,
    payload: CFDIIngestRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Parsea de forma 100% determinista un CFDI 4.0 XML y lo almacena con RFC cifrado."""
    comp = db.get(ComprobacionMes, comprobacion_id)
    if comp is None:
        raise HTTPException(status_code=404, detail="Comprobación mensual no encontrada.")

    parser = CFDI40Parser()
    try:
        parsed = parser.parse_xml_bytes(payload.xml_content)
    except CFDIParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    from app.services.sat_validator import SATCompliancePipeline

    pipeline = SATCompliancePipeline(db)
    compliance_report = pipeline.run_full_validation(
        uuid_fiscal=parsed.uuid_fiscal,
        rfc_emisor=parsed.rfc_emisor,
        rfc_receptor=parsed.rfc_receptor,
        total=parsed.total,
        claves_prod_serv=[c.clave_prod_serv for c in parsed.conceptos],
    )

    datos_crudos = dict(parsed.datos_crudos_json)
    datos_crudos["validacion_sat"] = compliance_report.paso1_estatus_cfdi.to_dict()
    datos_crudos["validacion_lista_negra_69_69b"] = (
        compliance_report.paso2_lista_negra_69_69b.to_dict()
    )
    datos_crudos["pipeline_cumplimiento_sat"] = compliance_report.to_dict()
    datos_crudos["validacion_catalogo_sat"] = [
        {
            "clave_prod_serv": v.clave_prod_serv,
            "existe_en_catalogo_sat": v.existe_en_catalogo_sat,
            "vigente_sat": v.vigente_sat,
            "es_elegible_pocae": v.es_elegible_pocae,
            "descripcion_sat": v.descripcion_sat,
        }
        for v in compliance_report.paso3_conceptos_catalogo
    ]

    detalle = ComprobanteDetalle(
        comprobacion_id=comp.id,
        tipo_documento=TipoDocumento.CFDI_XML,
        uuid_fiscal=parsed.uuid_fiscal,
        fecha_emision=parsed.fecha_emision,
        subtotal=parsed.subtotal,
        iva=parsed.iva,
        retenciones=parsed.retenciones,
        total=parsed.total,
        rubro_gasto=parsed.rubro_gasto,
        pdf_asociado_path=payload.pdf_asociado_path,
        datos_crudos_json=datos_crudos,
    )
    detalle.set_rfc_emisor(parsed.rfc_emisor)
    db.add(detalle)
    db.commit()
    db.refresh(detalle)

    return {
        "comprobante_id": str(detalle.id),
        "uuid_fiscal": detalle.uuid_fiscal,
        "rubro_gasto": detalle.rubro_gasto.value,
        "total": str(detalle.total),
        "cuadratura_valida": parsed.cuadratura_valida,
        "estatus_sat": compliance_report.paso1_estatus_cfdi.estado,
        "alerta_efos_69b": compliance_report.paso1_estatus_cfdi.alerta_efos_69b,
        "sancionado_69_o_69b": compliance_report.paso2_lista_negra_69_69b.bloquea_conciliacion,
        "aprobado_fiscalmente": compliance_report.aprobado_fiscalmente,
        "motivos_rechazo": compliance_report.motivos_rechazo,
    }


@router.post(
    "/comprobaciones/{comprobacion_id}/recibo-ocr",
    status_code=status.HTTP_201_CREATED,
    tags=["Ingesta Documental"],
)
def ingestar_recibo_ocr(
    comprobacion_id: uuid.UUID,
    payload: ReceiptOCRIngestRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Extrae recibo no timbrado con Surya OCR + Aegis/Gemini y marca confirmación humana."""
    comp = db.get(ComprobacionMes, comprobacion_id)
    if comp is None:
        raise HTTPException(status_code=404, detail="Comprobación mensual no encontrada.")

    extractor = ReceiptExtractorService()
    extracted = extractor.process_receipt(
        source=payload.ocr_text_content.encode("utf-8"),
        justificacion_comentarios=payload.justificacion_comentarios,
        pdf_asociado_path=payload.pdf_asociado_path,
    )

    detalle = ComprobanteDetalle(
        comprobacion_id=comp.id,
        tipo_documento=TipoDocumento.RECIBO_OCR,
        uuid_fiscal=None,
        fecha_emision=extracted.fecha_emision,
        subtotal=extracted.subtotal,
        iva=extracted.iva,
        retenciones=Decimal("0.00"),
        total=extracted.total,
        rubro_gasto=extracted.rubro_gasto,
        pdf_asociado_path=payload.pdf_asociado_path,
        datos_crudos_json=extracted.datos_crudos_json,
    )
    detalle.set_rfc_emisor(extracted.rfc)
    db.add(detalle)
    db.commit()
    db.refresh(detalle)

    return {
        "comprobante_id": str(detalle.id),
        "tipo_documento": detalle.tipo_documento.value,
        "total": str(detalle.total),
        "requiere_confirmacion_humana": extracted.requiere_confirmacion_humana,
    }


@router.post(
    "/comprobaciones/{comprobacion_id}/registro-financiero",
    status_code=status.HTTP_201_CREATED,
    tags=["Ingesta Documental"],
)
def ingestar_poliza_o_banco(
    comprobacion_id: uuid.UUID,
    payload: FinancialRecordIngestRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Registra una Póliza Contable (`POLIZA`) o cargo en Estado de Cuenta (`ESTADO_CUENTA`)."""
    if payload.tipo_documento not in (TipoDocumento.POLIZA, TipoDocumento.ESTADO_CUENTA):
        raise HTTPException(
            status_code=400,
            detail="El tipo_documento debe ser POLIZA o ESTADO_CUENTA.",
        )

    comp = db.get(ComprobacionMes, comprobacion_id)
    if comp is None:
        raise HTTPException(status_code=404, detail="Comprobación mensual no encontrada.")

    detalle = ComprobanteDetalle(
        comprobacion_id=comp.id,
        tipo_documento=payload.tipo_documento,
        uuid_fiscal=None,
        fecha_emision=payload.fecha_emision,
        subtotal=payload.total,
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=payload.total,
        rubro_gasto=RubroGasto.SERVICIOS,
        datos_crudos_json={"referencia": payload.referencia},
    )
    detalle.set_rfc_emisor(payload.rfc_emisor)
    db.add(detalle)
    db.commit()
    db.refresh(detalle)

    return {
        "comprobante_id": str(detalle.id),
        "tipo_documento": detalle.tipo_documento.value,
        "total": str(detalle.total),
    }


@router.post(
    "/comprobaciones/{comprobacion_id}/conciliar",
    tags=["Conciliación y Dictamen Pre-COSIA"],
)
def ejecutar_conciliacion_manual(
    comprobacion_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ejecuta el motor de Conciliación Tripartita y actualiza el Semáforo Pre-COSIA."""
    reconciler = PreCosiaReconciler(db)
    try:
        result = reconciler.reconcile_comprobacion(comprobacion_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return {
        "comprobacion_id": str(result.comprobacion_id),
        "estatus_pre_cosia": result.estatus_pre_cosia.value,
        "total_comprobado": str(result.total_comprobado),
        "total_polizas": str(result.total_polizas),
        "total_banco": str(result.total_banco),
        "diferencia_calculada": str(result.diferencia_calculada),
        "incidencias": [
            {
                "id": str(inc.id),
                "tipo_incidencia": inc.tipo_incidencia.value,
                "descripcion": inc.descripcion,
                "fecha_limite_solventacion": inc.fecha_limite_solventacion.isoformat(),
                "estatus": inc.estatus.value,
            }
            for inc in result.incidencias_generadas
        ],
    }


@router.get(
    "/reportes/ficha-observaciones/{comprobacion_id}.pdf",
    tags=["Reportes Pre-COSIA"],
)
def descargar_ficha_observaciones_pdf(
    comprobacion_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> Response:
    """Genera y descarga la `Ficha_Observaciones_{Proyecto}_{Mes}.pdf`."""
    comp = db.get(ComprobacionMes, comprobacion_id)
    if comp is None:
        raise HTTPException(status_code=404, detail="Comprobación mensual no encontrada.")

    generator = ReportGeneratorService()
    filename, pdf_bytes = generator.generate_ficha_observaciones_pdf(comp)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get(
    "/reportes/cedula-precosia/{estado}/{mes}.xlsx",
    tags=["Reportes Pre-COSIA"],
)
def descargar_cedula_precosia_xlsx(
    estado: str,
    mes: int,
    db: Session = Depends(get_db),
) -> Response:
    """Genera y descarga la `Cedula_PreCOSIA_{Estado}_{Mes}.xlsx`."""
    stmt = (
        select(ComprobacionMes)
        .join(Proyecto, ComprobacionMes.proyecto_id == Proyecto.id)
        .where(Proyecto.estado == estado, ComprobacionMes.mes == mes)
    )
    comprobaciones = list(db.scalars(stmt).all())
    generator = ReportGeneratorService()
    filename, xlsx_bytes = generator.generate_cedula_precosia_xlsx(
        estado=estado, mes=mes, comprobaciones=comprobaciones
    )
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
