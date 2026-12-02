"""Eslabón 4: Motor Automatizado de Debida Diligencia (KYC/KYB) y Scoring PLD/EBR (`app/services/pld_scoring.py`).

Cumple con las obligaciones de la Ley Federal para la Prevención e Identificación de
Operaciones con Recursos de Procedencia Ilícita (LFPIORPI), Lineamientos UIF (Enfoque Basado
en Riesgo - EBR) y Art. 32-B Ter del CFF (Beneficiario Controlador) con costo $0.00 en APIs:

1. Forensia de RFC (Detección de Empresas de Reciente Creación / Shell Companies):
   Extrae matemáticamente la fecha de constitución/nacimiento de las posiciones 4-9 del RFC
   y calcula la antigüedad exacta en meses al momento de facturar.
2. Detección de Fraccionamiento ("Pitufeo" / Structuring) y Monopolio de Folios Consecutivos:
   Analiza el historial del emisor en PostgreSQL (`rfc_emisor_bindex`) buscando múltiples
   facturas cercanas, folios consecutivos dedicados a un solo receptor e importes redondos.
3. Coherencia de Perfil Transaccional (Giro `ClaveProdServ` vs `RegimenFiscal`):
   Detecta emisores "todólogos" que facturan divisiones industriales incompatibles.
4. Cruce con Padrón de Sanciones (Art. 69/69-B, SABG/SFP, OFAC SDN, ONU).
5. Generación del Expediente Digital KYB y Score PLD (0 a 100 puntos):
   - 0 a 29 pts  -> BAJO (VERDE: Debida Diligencia Simplificada)
   - 30 a 69 pts -> MEDIO (AMARILLO: Debida Diligencia Reforzada - Exige 32-D y Beneficiario Controlador)
   - 70 a 100 pts -> ALTO_CRITICO (ROJO: Bloqueo Preventivo por Operación Inusual PLD)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.schema import (
    ComprobanteDetalle,
    ExpedientePLDSujeto,
    ListaNegraSAT,
    NivelRiesgoPLD,
)
from app.security.encryption import generate_blind_index

logger = logging.getLogger(__name__)


@dataclass
class FactorRiesgoPLD:
    """Factor individual evaluado en la matriz de riesgo EBR/PLD."""

    codigo: str
    categoria: str
    descripcion: str
    puntos: int
    severidad: str  # "INFO" | "MEDIA" | "ALTA" | "CRITICA"


@dataclass
class PLDScoringResult:
    """Resultado integral del Eslabón 4: Investigación KYB y Score de Riesgo PLD."""

    rfc: str
    razon_social: str
    tipo_persona: str
    fecha_constitucion_rfc: date | None
    antiguedad_meses: int
    score_pld: int
    nivel_riesgo: NivelRiesgoPLD
    bloquea_semaforo_rojo: bool
    requiere_debida_diligencia_amarillo: bool
    alerta_empresa_reciente: bool = False
    alerta_fraccionamiento: bool = False
    alerta_folios_consecutivos: bool = False
    alerta_inconsistencia_giro: bool = False
    alerta_lista_negra_pld: bool = False
    opinion_32d_positiva: bool = False
    beneficiario_controlador_identificado: bool = False
    factores: list[FactorRiesgoPLD] = field(default_factory=list)
    resumen_dictamen_pld: str = ""


class PLDScoringService:
    """Motor de investigación de contrapartes (KYC/KYB) y cálculo de Score PLD (0-100)."""

    def __init__(self, db: Session) -> None:
        self.db = db

    @staticmethod
    def extract_rfc_creation_date(rfc: str) -> tuple[str, date | None]:
        """Extrae el tipo de persona y la fecha de constitución/nacimiento codificada en el RFC."""
        clean = rfc.strip().upper()
        if len(clean) == 12:
            tipo_persona = "MORAL"
            yymmdd = clean[3:9]
        elif len(clean) == 13:
            tipo_persona = "FISICA"
            yymmdd = clean[4:10]
        else:
            return "DESCONOCIDA", None

        if not yymmdd.isdigit():
            return tipo_persona, None

        yy = int(yymmdd[0:2])
        mm = int(yymmdd[2:4])
        dd = int(yymmdd[4:6])

        year = 2000 + yy if yy <= 26 else 1900 + yy
        try:
            return tipo_persona, date(year, mm, dd)
        except ValueError:
            return tipo_persona, None

    @staticmethod
    def calculate_months_between(start_date: date | None, ref_date: date) -> int:
        """Calcula los meses completos de antigüedad fiscal entre dos fechas."""
        if start_date is None:
            return 0
        months = (ref_date.year - start_date.year) * 12 + (ref_date.month - start_date.month)
        return max(0, months)

    def evaluate_subject(
        self,
        rfc: str,
        razon_social: str = "CONTRIBUYENTE INVESTIGADO",
        monto_operacion: Decimal | str = Decimal("0.00"),
        fecha_operacion: date | None = None,
        claves_prod_serv: list[str] | None = None,
        regimen_fiscal: str | None = None,
        cp_expedicion: str | None = None,
        folio_interno: str | None = None,
        persist: bool = True,
    ) -> PLDScoringResult:
        """Ejecuta los 5 vectores de investigación PLD sobre un RFC y calcula su Score (0-100)."""
        clean_rfc = rfc.strip().upper()
        ref_date = fecha_operacion or date(2026, 3, 15)
        monto_dec = (
            monto_operacion
            if isinstance(monto_operacion, Decimal)
            else Decimal(str(monto_operacion or "0.00"))
        )
        claves = [c.strip() for c in (claves_prod_serv or []) if c and c.strip()]

        tipo_persona, fecha_const = self.extract_rfc_creation_date(clean_rfc)
        antiguedad_meses = self.calculate_months_between(fecha_const, ref_date)

        factores: list[FactorRiesgoPLD] = []
        score = 0

        alerta_reciente = False
        alerta_fracc = False
        alerta_folios = False
        alerta_giro = False
        alerta_lista = False

        # ------------------------------------------------------------------
        # VECTOR 1: Forensia de Antigüedad del RFC (Detección Shell Company)
        # ------------------------------------------------------------------
        if fecha_const is None:
            score += 35
            alerta_reciente = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-RFC-01",
                    categoria="Antigüedad / Estructura RFC",
                    descripcion=f"El RFC '{clean_rfc}' no contiene una fecha válida de constitución/nacimiento.",
                    puntos=35,
                    severidad="ALTA",
                )
            )
        elif tipo_persona == "MORAL" and antiguedad_meses < 6:
            score += 40
            alerta_reciente = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-AGE-01",
                    categoria="Empresa de Reciente Creación (< 6 meses)",
                    descripcion=(
                        f"Persona Moral constituida el {fecha_const.isoformat()} "
                        f"({antiguedad_meses} meses de edad al facturar). "
                        "Indicador de alerta UIF de posible empresa fachada / vehículo de propósito específico."
                    ),
                    puntos=40,
                    severidad="ALTA",
                )
            )
        elif tipo_persona == "MORAL" and antiguedad_meses <= 12:
            score += 20
            alerta_reciente = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-AGE-02",
                    categoria="Empresa Joven (6 a 12 meses)",
                    descripcion=(
                        f"Persona Moral constituida el {fecha_const.isoformat()} "
                        f"({antiguedad_meses} meses de antigüedad). Requiere verificar capacidad material."
                    ),
                    puntos=20,
                    severidad="MEDIA",
                )
            )
        else:
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-AGE-OK",
                    categoria="Antigüedad Fiscal Consolidada",
                    descripcion=(
                        f"Constitución/alta en RFC: {fecha_const.isoformat()} "
                        f"({antiguedad_meses} meses / {round(antiguedad_meses / 12, 1)} años de historial)."
                    ),
                    puntos=0,
                    severidad="INFO",
                )
            )

        # ------------------------------------------------------------------
        # VECTOR 2: Cruce con Padrón de Sancionados (69-B, 69, SABG, OFAC)
        # ------------------------------------------------------------------
        rfc_bindex = generate_blind_index(clean_rfc)
        sancion = self.db.execute(
            select(ListaNegraSAT).where(ListaNegraSAT.rfc_bindex == rfc_bindex)
        ).scalar_one_or_none()

        if sancion is not None and sancion.bloquea_conciliacion:
            score += 85
            alerta_lista = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-SAN-01",
                    categoria=f"Lista de Sancionados ({sancion.articulo_cff})",
                    descripcion=(
                        f"Sujeto boletinado en padrón oficial ({sancion.articulo_cff} - {sancion.supuesto_situacion}): "
                        f"{sancion.oficio_sat_dof or 'Publicación oficial'}."
                    ),
                    puntos=85,
                    severidad="CRITICA",
                )
            )

        # ------------------------------------------------------------------
        # VECTOR 3: Historial Transaccional (Fraccionamiento, Folios e Importes Redondos)
        # ------------------------------------------------------------------
        prev_docs = list(
            self.db.execute(
                select(ComprobanteDetalle).where(
                    ComprobanteDetalle.rfc_emisor_bindex == rfc_bindex
                )
            )
            .scalars()
            .all()
        )
        num_ops = len(prev_docs) + 1
        monto_acumulado = sum((d.total for d in prev_docs), Decimal("0.00")) + monto_dec

        # 3.a Importes exactamente redondos en miles (>= $20,000 y múltiplo exacto de $10,000)
        if monto_dec >= Decimal("20000.00") and (monto_dec % Decimal("10000.00") == Decimal("0.00")):
            score += 15
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-TXN-ROUND",
                    categoria="Anomalía de Importe Redondo",
                    descripcion=(
                        f"El importe de la operación (${monto_dec:,.2f} MXN) es una cifra cerrada exacta en decenas de miles. "
                        "Patrón atípico en facturación comercial real con IVA desglosado."
                    ),
                    puntos=15,
                    severidad="MEDIA",
                )
            )

        # 3.b Fraccionamiento de operaciones (Pitufeo / Structuring)
        if len(prev_docs) >= 2 and monto_acumulado >= Decimal("150000.00"):
            score += 25
            alerta_fracc = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-TXN-FRACC",
                    categoria="Posible Fraccionamiento de Operaciones (Structuring)",
                    descripcion=(
                        f"Se detectan {num_ops} operaciones acumuladas del mismo RFC por un total de "
                        f"${monto_acumulado:,.2f} MXN. Posible división de contratos para no rebasar umbrales de licitación."
                    ),
                    puntos=25,
                    severidad="ALTA",
                )
            )

        # 3.c Monopolio de facturación / Folios consecutivos dedicados al mismo cliente
        folios_previos: list[int] = []
        for doc in prev_docs:
            raw = doc.datos_crudos_json or {}
            f_val = str(raw.get("folio", "")).strip()
            if f_val.isdigit():
                folios_previos.append(int(f_val))
        if folio_interno and folio_interno.strip().isdigit():
            folios_previos.append(int(folio_interno.strip()))

        if len(folios_previos) >= 2:
            folios_sorted = sorted(set(folios_previos))
            diffs = [
                folios_sorted[i + 1] - folios_sorted[i]
                for i in range(len(folios_sorted) - 1)
            ]
            if any(d == 1 for d in diffs):
                score += 20
                alerta_folios = True
                factores.append(
                    FactorRiesgoPLD(
                        codigo="PLD-TXN-FOLIO",
                        categoria="Monopolio de Facturación (Folios Consecutivos)",
                        descripcion=(
                            f"El proveedor emitió folios consecutivos ({folios_sorted}) para este proyecto. "
                            "Indica ausencia de otros clientes en el mercado (dependencia económica 100%)."
                        ),
                        puntos=20,
                        severidad="MEDIA",
                    )
                )

        # ------------------------------------------------------------------
        # VECTOR 4: Coherencia de Perfil Fiscal y Giro (ClaveProdServ vs Régimen)
        # ------------------------------------------------------------------
        divisiones_sat: set[str] = {c[:2] for c in claves if len(c) >= 2}
        for doc in prev_docs:
            raw = doc.datos_crudos_json or {}
            for c_hist in raw.get("claves_prod_serv", []):
                if isinstance(c_hist, str) and len(c_hist) >= 2:
                    divisiones_sat.add(c_hist[:2])
            for conc in raw.get("conceptos", []):
                if isinstance(conc, dict):
                    c_str = str(conc.get("clave_prod_serv", ""))
                    if len(c_str) >= 2:
                        divisiones_sat.add(c_str[:2])

        # Si mezcla insumos agrícolas/químicos (10, 12) con cómputo/alimentos/consultoría dispares (>= 3 divisiones distintas)
        if len(divisiones_sat) >= 3 or ("50" in divisiones_sat and len(divisiones_sat) >= 2):
            score += 25
            alerta_giro = True
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-GIRO-01",
                    categoria="Inconsistencia de Giro Comercial (Emisor Multigiro)",
                    descripcion=(
                        f"El RFC factura en divisiones del SAT dispares ({sorted(divisiones_sat)}). "
                        "Riesgo de comercializadora sin especialización técnica comprobable."
                    ),
                    puntos=25,
                    severidad="ALTA",
                )
            )

        if regimen_fiscal and regimen_fiscal.strip() in {"605", "608", "616"}:
            score += 30
            factores.append(
                FactorRiesgoPLD(
                    codigo="PLD-REG-01",
                    categoria="Régimen Fiscal Incompatible",
                    descripcion=(
                        f"El Régimen Fiscal '{regimen_fiscal}' (Sueldos/Sin Obligaciones) es incompatible "
                        "con la facturación empresarial de insumos o servicios."
                    ),
                    puntos=30,
                    severidad="ALTA",
                )
            )

        # ------------------------------------------------------------------
        # VECTOR 5: Mitigantes de Debida Diligencia Reforzada (Expediente Previo)
        # ------------------------------------------------------------------
        existing = self.db.execute(
            select(ExpedientePLDSujeto).where(ExpedientePLDSujeto.rfc_bindex == rfc_bindex)
        ).scalar_one_or_none()

        op_32d = existing.opinion_32d_positiva if existing else False
        ben_ctrl = existing.beneficiario_controlador_identificado if existing else False

        if op_32d and ben_ctrl and not alerta_lista:
            mitigacion = min(score, 25)
            if mitigacion > 0:
                score -= mitigacion
                factores.append(
                    FactorRiesgoPLD(
                        codigo="PLD-MIT-01",
                        categoria="Mitigación por Debida Diligencia Reforzada",
                        descripcion=(
                            "Sujeto cuenta con Opinión de Cumplimiento 32-D Positiva y "
                            "Beneficiario Controlador (Art. 32-B Ter CFF) verificado en expediente."
                        ),
                        puntos=-mitigacion,
                        severidad="INFO",
                    )
                )

        score = max(0, min(100, score))

        if score >= 70:
            nivel = NivelRiesgoPLD.ALTO_CRITICO
            bloquea_rojo = True
            requiere_amarillo = False
            resumen = (
                f"RIESGO PLD ALTO/CRÍTICO ({score}/100 pts): Bloqueo preventivo obligatorio. "
                "Posible operación inusual, empresa fachada de reciente creación o sujeto sancionado."
            )
        elif score >= 30:
            nivel = NivelRiesgoPLD.MEDIO
            bloquea_rojo = False
            requiere_amarillo = True
            resumen = (
                f"RIESGO PLD MEDIO ({score}/100 pts): Requiere Debida Diligencia Reforzada "
                "(Verificar Opinión 32-D Positiva e Identificación del Beneficiario Controlador)."
            )
        else:
            nivel = NivelRiesgoPLD.BAJO
            bloquea_rojo = False
            requiere_amarillo = False
            resumen = (
                f"RIESGO PLD BAJO ({score}/100 pts): Sujeto con antigüedad y perfil transaccional consistente "
                "(Debida Diligencia Simplificada aprobada)."
            )

        if persist:
            self._upsert_expediente(
                rfc=clean_rfc,
                rfc_bindex=rfc_bindex,
                razon_social=razon_social,
                tipo_persona=tipo_persona,
                fecha_const=fecha_const,
                antiguedad_meses=antiguedad_meses,
                regimen_fiscal=regimen_fiscal,
                cp_expedicion=cp_expedicion,
                score=score,
                nivel=nivel,
                num_ops=num_ops,
                monto_acumulado=monto_acumulado,
                alerta_reciente=alerta_reciente,
                alerta_fracc=alerta_fracc,
                alerta_folios=alerta_folios,
                alerta_giro=alerta_giro,
                alerta_lista=alerta_lista,
                factores=factores,
                existing=existing,
            )

        return PLDScoringResult(
            rfc=clean_rfc,
            razon_social=razon_social,
            tipo_persona=tipo_persona,
            fecha_constitucion_rfc=fecha_const,
            antiguedad_meses=antiguedad_meses,
            score_pld=score,
            nivel_riesgo=nivel,
            bloquea_semaforo_rojo=bloquea_rojo,
            requiere_debida_diligencia_amarillo=requiere_amarillo,
            alerta_empresa_reciente=alerta_reciente,
            alerta_fraccionamiento=alerta_fracc,
            alerta_folios_consecutivos=alerta_folios,
            alerta_inconsistencia_giro=alerta_giro,
            alerta_lista_negra_pld=alerta_lista,
            opinion_32d_positiva=op_32d,
            beneficiario_controlador_identificado=ben_ctrl,
            factores=factores,
            resumen_dictamen_pld=resumen,
        )

    def _upsert_expediente(
        self,
        *,
        rfc: str,
        rfc_bindex: str,
        razon_social: str,
        tipo_persona: str,
        fecha_const: date | None,
        antiguedad_meses: int,
        regimen_fiscal: str | None,
        cp_expedicion: str | None,
        score: int,
        nivel: NivelRiesgoPLD,
        num_ops: int,
        monto_acumulado: Decimal,
        alerta_reciente: bool,
        alerta_fracc: bool,
        alerta_folios: bool,
        alerta_giro: bool,
        alerta_lista: bool,
        factores: list[FactorRiesgoPLD],
        existing: ExpedientePLDSujeto | None,
    ) -> ExpedientePLDSujeto:
        factores_dicts: list[dict[str, Any]] = [
            {
                "codigo": f.codigo,
                "categoria": f.categoria,
                "descripcion": f.descripcion,
                "puntos": f.puntos,
                "severidad": f.severidad,
            }
            for f in factores
        ]
        if existing is None:
            exp = ExpedientePLDSujeto(
                razon_social=razon_social,
                tipo_persona=tipo_persona,
                fecha_constitucion_rfc=fecha_const,
                antiguedad_meses=antiguedad_meses,
                regimen_fiscal=regimen_fiscal or "601",
                cp_domicilio_fiscal=cp_expedicion or "06600",
                score_pld=score,
                nivel_riesgo_pld=nivel,
                numero_operaciones_acumuladas=num_ops,
                monto_acumulado_operaciones=monto_acumulado,
                alerta_empresa_reciente=alerta_reciente,
                alerta_fraccionamiento=alerta_fracc,
                alerta_folios_consecutivos=alerta_folios,
                alerta_inconsistencia_giro=alerta_giro,
                alerta_lista_negra_pld=alerta_lista,
                factores_riesgo_json=factores_dicts,
                ultima_evaluacion=datetime.utcnow(),
            )
            exp.set_rfc(rfc)
            self.db.add(exp)
            self.db.commit()
            return exp

        if razon_social and razon_social != "CONTRIBUYENTE INVESTIGADO":
            existing.razon_social = razon_social
        existing.tipo_persona = tipo_persona
        existing.fecha_constitucion_rfc = fecha_const
        existing.antiguedad_meses = antiguedad_meses
        if regimen_fiscal:
            existing.regimen_fiscal = regimen_fiscal
        if cp_expedicion:
            existing.cp_domicilio_fiscal = cp_expedicion
        existing.score_pld = score
        existing.nivel_riesgo_pld = nivel
        existing.numero_operaciones_acumuladas = num_ops
        existing.monto_acumulado_operaciones = monto_acumulado
        existing.alerta_empresa_reciente = alerta_reciente
        existing.alerta_fraccionamiento = alerta_fracc
        existing.alerta_folios_consecutivos = alerta_folios
        existing.alerta_inconsistencia_giro = alerta_giro
        existing.alerta_lista_negra_pld = alerta_lista
        existing.factores_riesgo_json = factores_dicts
        existing.ultima_evaluacion = datetime.utcnow()
        self.db.commit()
        return existing

    def update_due_diligence_status(
        self,
        rfc: str,
        opinion_32d_positiva: bool,
        beneficiario_controlador_identificado: bool,
        dictamen_oficial: str | None = None,
    ) -> ExpedientePLDSujeto | None:
        """Actualiza la verificación de Opinión 32-D y Beneficiario Controlador y recalcula el Score PLD."""
        clean_rfc = rfc.strip().upper()
        bindex = generate_blind_index(clean_rfc)
        exp = self.db.execute(
            select(ExpedientePLDSujeto).where(ExpedientePLDSujeto.rfc_bindex == bindex)
        ).scalar_one_or_none()
        if exp is None:
            return None

        exp.opinion_32d_positiva = opinion_32d_positiva
        exp.beneficiario_controlador_identificado = beneficiario_controlador_identificado
        if dictamen_oficial is not None:
            exp.dictamen_oficial_cumplimiento = dictamen_oficial.strip()
        self.db.commit()

        # Re-evaluar el score con los nuevos mitigantes activos
        self.evaluate_subject(
            rfc=clean_rfc,
            razon_social=exp.razon_social,
            monto_operacion=exp.monto_acumulado_operaciones,
            regimen_fiscal=exp.regimen_fiscal,
            cp_expedicion=exp.cp_domicilio_fiscal,
            persist=True,
        )
        return exp

    def seed_initial_pld_subjects(self) -> int:
        """Siembra expedientes demostrativos de los 3 niveles de riesgo PLD (Bajo, Medio, Alto/Crítico)."""
        samples = [
            # 1. Riesgo BAJO (0 pts): Constituida en 2014 (11+ años), giro consistente, monto con centavos reales
            {
                "rfc": "IFS1408209A1",
                "razon_social": "INSUMOS FITOSANITARIOS DEL SUR S.A. DE C.V.",
                "monto": Decimal("185420.50"),
                "claves": ["10191509"],
                "regimen": "601",
            },
            # 2. Riesgo MEDIO (55 pts): Empresa recién creada en enero 2026 (< 3 meses) + importe redondo exacto
            {
                "rfc": "ASN260115AB9",
                "razon_social": "AGROSERVICIOS NUEVA GENERACION DEL BAJIO S.A. DE C.V.",
                "monto": Decimal("90000.00"),
                "claves": ["70141700"],
                "regimen": "601",
            },
            # 3. Riesgo ALTO/CRÍTICO (80 pts): Empresa creada hace 1 mes + Multigiro incompatible + Importe redondo
            {
                "rfc": "CMU260210XY4",
                "razon_social": "COMERCIALIZADORA MULTIGIRO Y SUMINISTROS EXPRESS S.A. DE C.V.",
                "monto": Decimal("250000.00"),
                "claves": ["10191509", "43211503", "50202201"],
                "regimen": "601",
            },
            # 4. Riesgo ALTO/CRÍTICO (100 pts): Listado en 69-B Definitivo (EFOS)
            {
                "rfc": "EFO18010169B",
                "razon_social": "COMERCIALIZADORA FANTASMA DEL SURESTE S.A. DE C.V.",
                "monto": Decimal("185400.00"),
                "claves": ["10191509"],
                "regimen": "601",
            },
        ]
        count = 0
        for s in samples:
            self.evaluate_subject(
                rfc=str(s["rfc"]),
                razon_social=str(s["razon_social"]),
                monto_operacion=s["monto"],  # type: ignore[arg-type]
                claves_prod_serv=s["claves"],  # type: ignore[arg-type]
                regimen_fiscal=str(s["regimen"]),
                persist=True,
            )
            count += 1
        return count
