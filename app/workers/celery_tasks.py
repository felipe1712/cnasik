"""Definición de colas y tareas Celery (`app/workers/celery_tasks.py`).

Orquesta en segundo plano:
1. Escaneo periódico de carpetas en Microsoft SharePoint (`/Comprobacion_2026/{Estado}/{Proyecto}/{Mes}/`).
2. Procesamiento de recibos con Surya OCR + Aegis + Gemini 1.5 Flash.
3. Conciliación tripartita y generación de reportes Pre-COSIA (.xlsx y .pdf).
"""

from __future__ import annotations

import logging
from typing import Any
import uuid

from celery import Celery
from celery.schedules import crontab
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.models.schema import ComprobacionMes, Proyecto
from app.services.reconciler import PreCosiaReconciler
from app.services.report_generator import ReportGeneratorService
from app.services.sharepoint_sync import SharePointSyncService

logger = logging.getLogger(__name__)
settings = get_settings()

celery_app = Celery(
    "precosia_worker",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="America/Mexico_City",
    enable_utc=True,
    beat_schedule={
        "scan-sharepoint-every-30-mins": {
            "task": "app.workers.celery_tasks.sync_and_reconcile_comprobacion_task",
            "schedule": crontab(minute="*/30"),
            "args": (),
        },
        "sync-sat-69-69b-open-data-daily": {
            "task": "app.workers.celery_tasks.sync_sat_blacklists_and_catalog_task",
            "schedule": crontab(hour=3, minute=0),
            "args": (),
        },
    },
)


@celery_app.task(name="app.workers.celery_tasks.reconcile_comprobacion_task")
def reconcile_comprobacion_task(comprobacion_id_str: str) -> dict[str, Any]:
    """Ejecuta la conciliación tripartita y genera la Ficha PDF en SharePoint."""
    comp_uuid = uuid.UUID(comprobacion_id_str)
    with SessionLocal() as db:
        reconciler = PreCosiaReconciler(db)
        result = reconciler.reconcile_comprobacion(comp_uuid)

        comprobacion = db.get(ComprobacionMes, comp_uuid)
        report_service = ReportGeneratorService()
        sp_service = SharePointSyncService()

        ficha_filename, pdf_bytes = report_service.generate_ficha_observaciones_pdf(
            comprobacion  # type: ignore[arg-type]
        )
        upload_meta = sp_service.upload_file_to_sharepoint(
            target_folder_path=comprobacion.sharepoint_folder_path,  # type: ignore[union-attr]
            filename=ficha_filename,
            file_bytes=pdf_bytes,
        )

        return {
            "comprobacion_id": str(result.comprobacion_id),
            "estatus_pre_cosia": result.estatus_pre_cosia.value,
            "total_comprobado": str(result.total_comprobado),
            "total_polizas": str(result.total_polizas),
            "total_banco": str(result.total_banco),
            "diferencia_calculada": str(result.diferencia_calculada),
            "incidencias_abiertas": len(result.incidencias_generadas),
            "ficha_pdf": ficha_filename,
            "sharepoint_upload": upload_meta,
        }


@celery_app.task(name="app.workers.celery_tasks.generate_state_cedula_task")
def generate_state_cedula_task(estado: str, mes: int, ejercicio: int = 2026) -> dict[str, Any]:
    """Genera la Cédula Estatal Pre-COSIA `.xlsx` y la deposita en SharePoint."""
    with SessionLocal() as db:
        stmt = (
            select(ComprobacionMes)
            .join(Proyecto, ComprobacionMes.proyecto_id == Proyecto.id)
            .where(
                Proyecto.estado == estado,
                ComprobacionMes.mes == mes,
                ComprobacionMes.ejercicio == ejercicio,
            )
        )
        comprobaciones = list(db.scalars(stmt).all())
        report_service = ReportGeneratorService()
        sp_service = SharePointSyncService()

        filename, xlsx_bytes = report_service.generate_cedula_precosia_xlsx(
            estado=estado, mes=mes, comprobaciones=comprobaciones
        )
        target_folder = f"{settings.SHAREPOINT_ROOT_FOLDER}/{estado}"
        upload_meta = sp_service.upload_file_to_sharepoint(
            target_folder_path=target_folder,
            filename=filename,
            file_bytes=xlsx_bytes,
        )
        return {
            "estado": estado,
            "mes": mes,
            "ejercicio": ejercicio,
            "proyectos_incluidos": len(comprobaciones),
            "cedula_xlsx": filename,
            "sharepoint_upload": upload_meta,
        }


@celery_app.task(name="app.workers.celery_tasks.sync_and_reconcile_comprobacion_task")
def sync_and_reconcile_comprobacion_task() -> dict[str, Any]:
    """Tarea periódica que recorre las comprobaciones activas y dispara su conciliación."""
    processed = 0
    with SessionLocal() as db:
        comprobaciones = list(db.scalars(select(ComprobacionMes)).all())
        reconciler = PreCosiaReconciler(db)
        for comp in comprobaciones:
            reconciler.reconcile_comprobacion(comp.id)
            processed += 1
    return {"status": "completed", "comprobaciones_reconciliadas": processed}


@celery_app.task(name="app.workers.celery_tasks.sync_sat_blacklists_and_catalog_task")
def sync_sat_blacklists_and_catalog_task() -> dict[str, Any]:
    """Descarga diariamente los CSV de Datos Abiertos del SAT (Art. 69 y 69-B) y sincroniza /catalogos."""
    from app.services.sat_blacklist import SATBlacklistService
    from app.services.sat_catalog import SATCatalogService

    with SessionLocal() as db:
        cat_stats = SATCatalogService(db).sync_all_excel_files_in_folder()
        bl_stats = SATBlacklistService(db).download_official_sat_csvs_and_sync()
        return {
            "status": "completed",
            "catalogo_sat": cat_stats,
            "listas_negras_69_69b": bl_stats,
        }
