"""Motor de Conciliación Tripartita y Dictamen Pre-COSIA (`services/reconciler.py`).

Realiza la cuadratura tripartita mensual:
1. Suma(Comprobantes Facturas CFDI_XML + Recibos RECIBO_OCR)
2. Suma(Pólizas Contables + Transferencias POLIZA)
3. Suma(Cargos en Estados de Cuenta Bancarios ESTADO_CUENTA)

Determina el Semáforo Pre-COSIA:
- VERDE: Diferencia == $0.00, todos los UUIDs únicos, sin conceptos no elegibles,
  póliza y salida bancaria verificadas, y cero notas simples sin CFDI.
- AMARILLO: Cuadratura aritmética y bancaria correcta ($0.00), sin incidencias rojas,
  pero existen comprobantes de viáticos con notas simples (`RECIBO_OCR`) justificadas
  en comentarios.
- ROJO: Diferencias en montos > $0.01, pólizas faltantes, sin salida en banco,
  comprobantes duplicados (en el mismo proyecto o entre proyectos) o conceptos no elegibles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.schema import (
    ComprobacionMes,
    ComprobanteDetalle,
    EstatusIncidencia,
    EstatusPreCosia,
    IncidenciaGasto,
    TipoDocumento,
    TipoIncidencia,
)

TOLERANCIA_MONTO = Decimal("0.01")


def calcular_fecha_limite_solventacion(fecha_base: date | None = None, dias_habiles: int = 3) -> date:
    """Calcula Día Hábil +3 omitiendo sábados (5) y domingos (6)."""
    actual = fecha_base or date.today()
    agregados = 0
    while agregados < dias_habiles:
        actual += timedelta(days=1)
        if actual.weekday() < 5:
            agregados += 1
    return actual


@dataclass
class ReconciliationResult:
    """Resultado detallado de la ejecución del motor de conciliación Pre-COSIA."""

    comprobacion_id: uuid.UUID
    estatus_pre_cosia: EstatusPreCosia
    total_comprobado: Decimal
    total_polizas: Decimal
    total_banco: Decimal
    diferencia_calculada: Decimal
    incidencias_generadas: list[IncidenciaGasto] = field(default_factory=list)


class PreCosiaReconciler:
    """Motor determinista de conciliación tripartita y generación de incidencias."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def reconcile_comprobacion(
        self,
        comprobacion_id: uuid.UUID,
        reference_date: date | None = None,
    ) -> ReconciliationResult:
        """Concilia una comprobación mensual, actualiza sus totales y registra incidencias."""
        comprobacion = self.db.get(ComprobacionMes, comprobacion_id)
        if comprobacion is None:
            raise ValueError(f"ComprobacionMes {comprobacion_id} no existe.")

        # Limpiar incidencias abiertas previas para recalcular de forma idempotente
        for inc in list(comprobacion.incidencias):
            if inc.estatus == EstatusIncidencia.ABIERTA:
                self.db.delete(inc)
        self.db.flush()

        detalles = list(comprobacion.comprobantes)

        facturas_y_recibos = [
            d
            for d in detalles
            if d.tipo_documento in (TipoDocumento.CFDI_XML, TipoDocumento.RECIBO_OCR)
        ]
        polizas = [d for d in detalles if d.tipo_documento == TipoDocumento.POLIZA]
        estados_cuenta = [
            d for d in detalles if d.tipo_documento == TipoDocumento.ESTADO_CUENTA
        ]

        total_comprobado = sum(
            (Decimal(str(d.total)) for d in facturas_y_recibos), Decimal("0.00")
        ).quantize(Decimal("0.01"))
        total_polizas = sum(
            (Decimal(str(d.total)) for d in polizas), Decimal("0.00")
        ).quantize(Decimal("0.01"))
        total_banco = sum(
            (Decimal(str(d.total)) for d in estados_cuenta), Decimal("0.00")
        ).quantize(Decimal("0.01"))

        diff_polizas = abs(total_comprobado - total_polizas).quantize(Decimal("0.01"))
        diff_banco = abs(total_comprobado - total_banco).quantize(Decimal("0.01"))
        diferencia_calculada = max(diff_polizas, diff_banco).quantize(Decimal("0.01"))

        fecha_limite = calcular_fecha_limite_solventacion(reference_date, dias_habiles=3)
        nuevas_incidencias: list[IncidenciaGasto] = []

        def _crear_incidencia(
            tipo: TipoIncidencia,
            descripcion: str,
            comprobante_id: uuid.UUID | None = None,
        ) -> None:
            inc = IncidenciaGasto(
                comprobacion_id=comprobacion.id,
                comprobante_id=comprobante_id,
                tipo_incidencia=tipo,
                descripcion=descripcion,
                fecha_limite_solventacion=fecha_limite,
                estatus=EstatusIncidencia.ABIERTA,
            )
            self.db.add(inc)
            nuevas_incidencias.append(inc)

        # 1. Validación de existencia de Pólizas Contables
        if total_comprobado > Decimal("0.00") and not polizas:
            _crear_incidencia(
                TipoIncidencia.FALTA_POLIZA,
                "No se encontraron pólizas contables ni registros de transferencia para amparar los comprobantes del mes.",
            )

        # 2. Validación de existencia de Salida en Estado de Cuenta Bancario
        if total_comprobado > Decimal("0.00") and not estados_cuenta:
            _crear_incidencia(
                TipoIncidencia.SIN_SALIDA_BANCO,
                "No se encontró estado de cuenta bancario ni cargos verificados para el periodo.",
            )

        # 3. Validación de Cuadratura Tripartita (tolerancia $0.01)
        if diff_polizas > TOLERANCIA_MONTO or diff_banco > TOLERANCIA_MONTO:
            _crear_incidencia(
                TipoIncidencia.DIFERENCIA_MONTOS,
                (
                    f"Descuadre en conciliación tripartita: "
                    f"Comprobado=${total_comprobado:,.2f}, "
                    f"Pólizas=${total_polizas:,.2f}, "
                    f"Banco=${total_banco:,.2f} "
                    f"(Diferencia máxima=${diferencia_calculada:,.2f})."
                ),
            )

        # 4. Validación de UUIDs duplicados (dentro de la misma comprobación o en otros proyectos)
        seen_uuids: set[str] = set()
        tiene_claves_revision_tecnica = False
        for doc in facturas_y_recibos:
            if doc.uuid_fiscal:
                uuid_norm = doc.uuid_fiscal.strip().upper()
                if uuid_norm in seen_uuids:
                    _crear_incidencia(
                        TipoIncidencia.DUPLICADO,
                        f"El UUID fiscal {uuid_norm} está duplicado dentro del mismo cierre mensual.",
                        comprobante_id=doc.id,
                    )
                seen_uuids.add(uuid_norm)

                # Verificar si el mismo UUID fue cargado en otra comprobación o proyecto
                stmt = select(ComprobanteDetalle).where(
                    ComprobanteDetalle.uuid_fiscal == uuid_norm,
                    ComprobanteDetalle.id != doc.id,
                )
                external_dups = list(self.db.scalars(stmt).all())
                if external_dups:
                    _crear_incidencia(
                        TipoIncidencia.DUPLICADO,
                        f"El UUID fiscal {uuid_norm} ya fue presentado en otra comprobación/proyecto.",
                        comprobante_id=doc.id,
                    )

            # 5. Validación de cuadratura aritmética interna y elegibilidad del comprobante
            raw = doc.datos_crudos_json or {}
            totales_raw = raw.get("totales", {})
            if totales_raw.get("cuadratura_valida") is False:
                _crear_incidencia(
                    TipoIncidencia.DIFERENCIA_MONTOS,
                    f"El comprobante {doc.uuid_fiscal or doc.id} presenta descuadre aritmético interno.",
                    comprobante_id=doc.id,
                )

            clasificacion_raw = raw.get("clasificacion_pocae", {})
            if clasificacion_raw.get("tiene_conceptos_no_elegibles") is True or raw.get(
                "concepto_no_elegible"
            ) is True:
                _crear_incidencia(
                    TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                    f"El comprobante {doc.uuid_fiscal or doc.id} contiene claves SAT no elegibles para POCAE 2026.",
                    comprobante_id=doc.id,
                )

            # 5.b Validación de cada concepto contra el Catálogo Oficial del SAT y Lista Blanca de la Dependencia (Eslabón 3)
            from app.models.schema import NivelAutorizacionDependencia
            from app.services.sat_catalog import SATCatalogService

            catalog_service = SATCatalogService(self.db)
            for concepto_item in raw.get("conceptos", []):
                clave_sat = str(concepto_item.get("clave_prod_serv", "")).strip()
                if clave_sat:
                    val_info = catalog_service.validate_clave_prod_serv(clave_sat)
                    if not val_info.vigente_sat or not val_info.es_elegible_pocae:
                        _crear_incidencia(
                            TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                            (
                                f"[ESLABÓN 3 - LISTA BLANCA DEPENDENCIA] La ClaveProdServ SAT '{clave_sat}' "
                                f"({val_info.descripcion_sat}) del CFDI {doc.uuid_fiscal or doc.id} "
                                f"no está autorizada para facturar en POCAE 2026 "
                                f"({val_info.lineamiento_normativo or 'Fuera de Lista Blanca'})."
                            ),
                            comprobante_id=doc.id,
                        )
                    elif (
                        val_info.nivel_autorizacion_dependencia
                        == NivelAutorizacionDependencia.REVISION_TECNICA
                    ):
                        tiene_claves_revision_tecnica = True

            # 5.c Validación del estatus fiscal ante el Web Service del SAT (Vigente vs Cancelado / EFOS 69-B)
            sat_status_raw = raw.get("validacion_sat", {})
            estado_sat = str(sat_status_raw.get("estado", "Vigente")).strip().lower()
            if estado_sat in ("cancelado", "no encontrado"):
                _crear_incidencia(
                    TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                    (
                        f"El CFDI {doc.uuid_fiscal or doc.id} reporta estatus '{sat_status_raw.get('estado')}' "
                        f"ante el Web Service oficial del SAT."
                    ),
                    comprobante_id=doc.id,
                )
            if sat_status_raw.get("alerta_efos_69b") is True:
                _crear_incidencia(
                    TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                    (
                        f"ALERTA CRÍTICA ART. 69-B CFF (EFOS): El emisor del CFDI {doc.uuid_fiscal or doc.id} "
                        f"aparece listado por el SAT en operaciones presuntamente inexistentes."
                    ),
                    comprobante_id=doc.id,
                )

            # 5.d Revisión encadenada contra el Padrón Local de Sancionados SAT Art. 69 y 69-B
            from app.services.sat_blacklist import SATBlacklistService

            blacklist_service = SATBlacklistService(self.db)
            try:
                rfc_emisor_plain = doc.get_rfc_emisor()
            except Exception:
                rfc_emisor_plain = ""

            if rfc_emisor_plain:
                bl_check = blacklist_service.check_rfc(rfc_emisor_plain)
                if bl_check.encontrado_en_lista and bl_check.bloquea_conciliacion:
                    _crear_incidencia(
                        TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                        (
                            f"ALERTA SANCIONADO SAT ART. {bl_check.articulo_cff} CFF ({bl_check.supuesto_situacion}): "
                            f"El emisor {bl_check.rfc} ({bl_check.razon_social}) del comprobante "
                            f"{doc.uuid_fiscal or doc.id} se encuentra en las listas negras del SAT "
                            f"({bl_check.oficio_sat_dof or 'Datos Abiertos SAT'})."
                        ),
                        comprobante_id=doc.id,
                    )

                # 5.e Eslabón 4: Investigación Automatizada KYB/KYC y Score PLD/EBR (0-100 pts)
                from app.services.pld_scoring import PLDScoringService

                pld_service = PLDScoringService(self.db)
                claves_doc = [
                    str(c.get("clave_prod_serv", "")).strip()
                    for c in raw.get("conceptos", [])
                    if isinstance(c, dict) and c.get("clave_prod_serv")
                ]
                pld_res = pld_service.evaluate_subject(
                    rfc=rfc_emisor_plain,
                    razon_social=str(raw.get("nombre_emisor", "PROVEEDOR INVESTIGADO")),
                    monto_operacion=doc.total,
                    fecha_operacion=doc.fecha_emision,
                    claves_prod_serv=claves_doc,
                    regimen_fiscal=str(raw.get("regimen_fiscal_emisor", "601")),
                    cp_expedicion=str(raw.get("lugar_expedicion", "06600")),
                    folio_interno=str(raw.get("folio", "")),
                    persist=True,
                )
                if pld_res.bloquea_semaforo_rojo:
                    _crear_incidencia(
                        TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                        (
                            f"[ESLABÓN 4 - RIESGO CRÍTICO PLD ({pld_res.score_pld}/100 pts)] "
                            f"Emisor {rfc_emisor_plain}: {pld_res.resumen_dictamen_pld}"
                        ),
                        comprobante_id=doc.id,
                    )
                elif pld_res.requiere_debida_diligencia_amarillo:
                    tiene_claves_revision_tecnica = True


        # 6. Evaluación de recibos OCR (viáticos rurales / notas simples)
        recibos_ocr = [
            d for d in facturas_y_recibos if d.tipo_documento == TipoDocumento.RECIBO_OCR
        ]
        recibos_sin_justificacion = [
            r
            for r in recibos_ocr
            if not bool((r.datos_crudos_json or {}).get("justificado_en_comentarios", True))
        ]
        for r_invalido in recibos_sin_justificacion:
            _crear_incidencia(
                TipoIncidencia.CONCEPTO_NO_ELEGIBLE,
                f"Nota simple de viáticos ({r_invalido.id}) sin justificación en comentarios.",
                comprobante_id=r_invalido.id,
            )

        # Determinación del Semáforo Pre-COSIA
        if nuevas_incidencias or total_comprobado == Decimal("0.00"):
            estatus = EstatusPreCosia.ROJO
        elif recibos_ocr or tiene_claves_revision_tecnica:
            # Cuadratura exacta ($0.00) y sin incidencias rojas, pero con notas de viáticos justificadas
            # o con claves SAT marcadas como REVISION_TECNICA en la Lista Blanca de la Dependencia
            estatus = EstatusPreCosia.AMARILLO
        else:
            estatus = EstatusPreCosia.VERDE

        comprobacion.total_comprobado = total_comprobado
        comprobacion.total_polizas = total_polizas
        comprobacion.total_banco = total_banco
        comprobacion.diferencia_calculada = diferencia_calculada
        comprobacion.estatus_pre_cosia = estatus

        self.db.commit()
        self.db.refresh(comprobacion)

        return ReconciliationResult(
            comprobacion_id=comprobacion.id,
            estatus_pre_cosia=estatus,
            total_comprobado=total_comprobado,
            total_polizas=total_polizas,
            total_banco=total_banco,
            diferencia_calculada=diferencia_calculada,
            incidencias_generadas=nuevas_incidencias,
        )
