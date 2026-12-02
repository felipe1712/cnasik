"""Cargador e Indexador del Catálogo Oficial del SAT (`c_ClaveProdServ`) y Lista Blanca Autorizada de la Dependencia (`app/services/sat_catalog.py`).

Arquitectura de Doble Capa para el Eslabón 3:
- **Capa 3.A (Catálogo General SAT)**: Lee los archivos `.xlsx` en `catalogos/` con las
  claves oficiales del SAT (`c_ClaveProdServ`) para verificar que la clave exista y esté vigente.
- **Capa 3.B (Lista Blanca Autorizada por la Dependencia / SENASICA)**: Lee los archivos `.xlsx`
  en `catalogos/autorizados_dependencia/` con la matriz de productos y servicios que la
  dependencia sí autoriza facturar en los proyectos POCAE 2026, clasificando cada clave en:
  * `AUTORIZADO` -> Semáforo **VERDE**
  * `REVISION_TECNICA` -> Semáforo **AMARILLO** (requiere nota técnica / validación)
  * `NO_AUTORIZADO` -> Semáforo **ROJO** (genera incidencia `CONCEPTO_NO_ELEGIBLE`)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import logging
from pathlib import Path
import re

from openpyxl import Workbook, load_workbook
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.schema import (
    CatalogoSATProdServ,
    ConfiguracionSistema,
    NivelAutorizacionDependencia,
    RubroGasto,
)
from app.services.cfdi_parser import (
    POCAE_MATERIALES_PREFIXES,
    POCAE_NON_ELIGIBLE_PREFIXES,
    POCAE_PERSONAL_PREFIXES,
    POCAE_SERVICIOS_PREFIXES,
)

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_CATALOGOS_DIR = PROJECT_ROOT / "catalogos"
DEFAULT_AUTORIZADOS_DIR = DEFAULT_CATALOGOS_DIR / "autorizados_dependencia"

CLAVE_8_DIGITS_RE = re.compile(r"^\d{8}$")

# Claves reales del Catálogo SAT c_ClaveProdServ con su nivel en Lista Blanca de la Dependencia
BASE_SAT_CLAVES_POCAE: list[
    tuple[str, str, str, str, str, RubroGasto, NivelAutorizacionDependencia, str, str]
] = [
    (
        "10191509",
        "Trampas o atrayentes para control de insectos y plagas agrícolas",
        "Sí",
        "No",
        "Feromonas, trampas McPhail, trampas Jackson, control mosca de la fruta",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "25201",
        "Autorizado en Anexo Técnico Operativo POCAE 2026 - Campañas Fitosanitarias",
    ),
    (
        "10191500",
        "Plaguicidas o repelentes de plagas fitosanitarias",
        "Opcional",
        "Opcional",
        "Insecticidas biológicos, Spinosad, cebo selectivo",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "25201",
        "Autorizado con registro COFEPRIS vigente",
    ),
    (
        "12161500",
        "Reactivos de diagnóstico e indicadores químicos de laboratorio",
        "Sí",
        "No",
        "Reactivos PCR, kits ELISA, primers diagnóstico molecular",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "25501",
        "Autorizado para laboratorios de diagnóstico fitozoosanitario",
    ),
    (
        "15101505",
        "Combustible diésel para parque vehicular oficial de campo",
        "Sí",
        "Sí",
        "Diesel automotriz brigadas de inspección",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "26102",
        "Autorizado con bitácora de recorrido de vehículos oficiales",
    ),
    (
        "15101514",
        "Gasolina regular (menor a 91 octanos) para vehículos oficiales",
        "Sí",
        "Sí",
        "Gasolina Magna, combustible recorridos de vigilancia epidemiológica",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "26102",
        "Autorizado con bitácora vehicular",
    ),
    (
        "15101515",
        "Gasolina premium para vehículos oficiales",
        "Sí",
        "Sí",
        "Gasolina Premium parque vehicular",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.REVISION_TECNICA,
        "26102",
        "Sujeto a Revisión Técnica (Semáforo AMARILLO): requiere justificar por qué no se adquirió gasolina regular",
    ),
    (
        "41116100",
        "Equipos y suministros de análisis clínico y microbiológico veterinario",
        "Sí",
        "No",
        "Tubos Vacutainer, hisopos estériles, medios de transporte viral",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "25501",
        "Autorizado en campañas zoosanitarias",
    ),
    (
        "42121600",
        "Instrumental y suministros de medicina veterinaria y zoosanitaria",
        "Sí",
        "No",
        "Jeringas tuberculina, aretes de identificación SINIIGA, agujas",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "25401",
        "Autorizado en campañas zoosanitarias",
    ),
    (
        "46181500",
        "Ropa y equipo de protección personal (EPP) de bioseguridad",
        "Sí",
        "No",
        "Overoles Tyvek, guantes de nitrilo, cubrebocas N95, botas sanitarias",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.AUTORIZADO,
        "27201",
        "Autorizado para brigadas de campo y puntos de verificación",
    ),
    (
        "78181500",
        "Servicios de mantenimiento y reparación de vehículos oficiales de campo",
        "Sí",
        "No",
        "Servicio preventivo camionetas pick-up, alineación, frenos",
        RubroGasto.SERVICIOS,
        NivelAutorizacionDependencia.REVISION_TECNICA,
        "35501",
        "Sujeto a Revisión Técnica (Semáforo AMARILLO): verificar que el vehículo pertenezca al padrón oficial del proyecto",
    ),
    (
        "80111600",
        "Servicios de personal temporal o profesionales técnicos en campo",
        "Sí",
        "No",
        "Honorarios profesionales fitosanitarios, médicos veterinarios acreditados",
        RubroGasto.PERSONAL,
        NivelAutorizacionDependencia.AUTORIZADO,
        "12101",
        "Autorizado para plantilla técnica autorizada en Anexo Técnico",
    ),
    (
        "80111701",
        "Servicios de contratación de personal técnico operativo",
        "Sí",
        "No",
        "Auxiliares de campo, inspectores de movilización",
        RubroGasto.PERSONAL,
        NivelAutorizacionDependencia.AUTORIZADO,
        "12101",
        "Autorizado para plantilla operativa",
    ),
    (
        "81101500",
        "Servicios de ingeniería agronómica y diagnóstico fitosanitario",
        "Sí",
        "No",
        "Muestreo, trampeo y dictamen técnico",
        RubroGasto.SERVICIOS,
        NivelAutorizacionDependencia.AUTORIZADO,
        "33901",
        "Autorizado en Anexo Técnico",
    ),
    (
        "90101501",
        "Restaurantes y servicios de alimentación (viáticos oficiales en comisión)",
        "Sí",
        "No",
        "Consumo de alimentos en comisión oficial fitozoosanitaria",
        RubroGasto.SERVICIOS,
        NivelAutorizacionDependencia.REVISION_TECNICA,
        "37501",
        "Sujeto a Revisión Técnica (Semáforo AMARILLO): verificar oficio de comisión y tabulador máximo diario",
    ),
    (
        "90111501",
        "Hoteles y hospedaje en comisión oficial de trabajo",
        "Sí",
        "No",
        "Pernocta de brigadas técnicas en campo",
        RubroGasto.SERVICIOS,
        NivelAutorizacionDependencia.AUTORIZADO,
        "37501",
        "Autorizado con oficio de comisión",
    ),
    (
        "50202201",
        "Bebidas alcohólicas, cerveza o licores (NO AUTORIZADO POR LA DEPENDENCIA)",
        "Sí",
        "Sí",
        "Bebidas alcohólicas, vinos, licores",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.NO_AUTORIZADO,
        "00000",
        "Estrictamente prohibido en lineamientos de gasto público POCAE 2026",
    ),
    (
        "54101500",
        "Joyería fina y artículos de lujo (NO AUTORIZADO POR LA DEPENDENCIA)",
        "Sí",
        "No",
        "Artículos suntuarios no autorizados",
        RubroGasto.MATERIALES,
        NivelAutorizacionDependencia.NO_AUTORIZADO,
        "00000",
        "Concepto no elegible en programas federales",
    ),
]


@dataclass
class ClaveSATValidationInfo:
    """Resultado de validar una `ClaveProdServ` en el Eslabón 3 (Catálogo SAT + Lista Blanca Dependencia)."""

    clave_prod_serv: str
    existe_en_catalogo_sat: bool
    vigente_sat: bool
    es_elegible_pocae: bool
    nivel_autorizacion_dependencia: NivelAutorizacionDependencia
    en_lista_blanca_dependencia: bool
    rubro_pocae: RubroGasto
    descripcion_sat: str
    partida_presupuestal_cog: str | None = None
    lineamiento_normativo: str | None = None


def infer_pocae_rules_from_code(clave: str) -> tuple[RubroGasto, bool]:
    """Infiere el rubro POCAE y elegibilidad base a partir del prefijo de 8 dígitos del SAT."""
    code = clave.strip()
    es_elegible = not any(code.startswith(p) for p in POCAE_NON_ELIGIBLE_PREFIXES)

    if any(code.startswith(p) for p in POCAE_PERSONAL_PREFIXES):
        return RubroGasto.PERSONAL, es_elegible
    if any(code.startswith(p) for p in POCAE_MATERIALES_PREFIXES):
        return RubroGasto.MATERIALES, es_elegible
    if any(code.startswith(p) for p in POCAE_SERVICIOS_PREFIXES):
        return RubroGasto.SERVICIOS, es_elegible

    if code[:2].isdigit() and int(code[:2]) < 65:
        return RubroGasto.MATERIALES, es_elegible
    return RubroGasto.SERVICIOS, es_elegible


class SATCatalogService:
    """Servicio de carga desde `catalogos/` y `catalogos/autorizados_dependencia/`."""

    MODO_LISTA_BLANCA_CONFIG_KEY = "MODO_ESTRICTO_LISTA_BLANCA_DEPENDENCIA"

    def __init__(
        self,
        db: Session,
        catalogos_dir: Path | None = None,
        autorizados_dir: Path | None = None,
    ) -> None:
        self.db = db
        self.catalogos_dir = catalogos_dir or DEFAULT_CATALOGOS_DIR
        self.autorizados_dir = autorizados_dir or (
            self.catalogos_dir / "autorizados_dependencia"
        )
        self.catalogos_dir.mkdir(parents=True, exist_ok=True)
        self.autorizados_dir.mkdir(parents=True, exist_ok=True)

    def is_strict_whitelist_mode_enabled(self) -> bool:
        """Indica si el sistema exige que toda clave esté explícitamente en la Lista Blanca de la Dependencia."""
        cfg = self.db.scalar(
            select(ConfiguracionSistema).where(
                ConfiguracionSistema.clave == self.MODO_LISTA_BLANCA_CONFIG_KEY
            )
        )
        if cfg is None:
            return False
        return cfg.get_valor().strip().upper() in ("TRUE", "1", "SI", "SÍ", "ACTIVO")

    def set_strict_whitelist_mode(self, enabled: bool, updated_by: str = "admin") -> bool:
        """Activa o desactiva el Modo Estricto de Lista Blanca de la Dependencia."""
        cfg = self.db.scalar(
            select(ConfiguracionSistema).where(
                ConfiguracionSistema.clave == self.MODO_LISTA_BLANCA_CONFIG_KEY
            )
        )
        val_str = "TRUE" if enabled else "FALSE"
        if cfg is None:
            cfg = ConfiguracionSistema(
                clave=self.MODO_LISTA_BLANCA_CONFIG_KEY,
                categoria="CATALOGO_DEPENDENCIA",
                descripcion=(
                    "Cuando está en TRUE, cualquier ClaveProdServ que no esté en la Lista Blanca "
                    "Autorizada por la Dependencia genera incidencia en el Eslabón 3."
                ),
                es_secreto=False,
                actualizado_por=updated_by,
            )
            cfg.set_valor(val_str, es_secreto=False)
            self.db.add(cfg)
        else:
            cfg.set_valor(val_str, es_secreto=False)
            cfg.actualizado_por = updated_by
        self.db.commit()
        return enabled

    def ensure_base_excel_exists(self) -> Path:
        """Crea tanto el Excel base del SAT en `catalogos/` como la plantilla de Lista Blanca en `catalogos/autorizados_dependencia/`."""
        xlsx_files = list(self.catalogos_dir.glob("*.xlsx"))
        target_path = self.catalogos_dir / "catalogo_sat_pocae_2026_base.xlsx"
        if not xlsx_files:
            wb = Workbook()
            ws = wb.active
            ws.title = "c_ClaveProdServ"
            ws.append(
                [
                    "c_ClaveProdServ",
                    "Descripción",
                    "Incluye IVA trasladado",
                    "Incluye IEPS trasladado",
                    "Palabras similares",
                    "Rubro POCAE",
                    "Nivel Autorización Dependencia",
                    "Partida COG",
                    "Lineamiento Normativo",
                ]
            )
            for (
                clave,
                desc,
                iva,
                ieps,
                sim,
                rubro,
                nivel,
                cog,
                lin,
            ) in BASE_SAT_CLAVES_POCAE:
                ws.append(
                    [clave, desc, iva, ieps, sim, rubro.value, nivel.value, cog, lin]
                )
            wb.save(target_path)

        # Crear también plantilla de Lista Blanca de la Dependencia si no existe
        dep_files = list(self.autorizados_dir.glob("*.xlsx"))
        if not dep_files:
            dep_path = (
                self.autorizados_dir / "plantilla_lista_blanca_dependencia_2026.xlsx"
            )
            wb_dep = Workbook()
            ws_dep = wb_dep.active
            ws_dep.title = "Autorizados_Dependencia"
            ws_dep.append(
                [
                    "c_ClaveProdServ",
                    "Descripción Autorizada por la Dependencia",
                    "Rubro POCAE (PERSONAL / MATERIALES / SERVICIOS)",
                    "Nivel Autorización (AUTORIZADO / REVISION_TECNICA / NO_AUTORIZADO)",
                    "Partida Presupuestal COG",
                    "Lineamiento / Observación Normativa",
                ]
            )
            for (
                clave,
                desc,
                _iva,
                _ieps,
                _sim,
                rubro,
                nivel,
                cog,
                lin,
            ) in BASE_SAT_CLAVES_POCAE:
                ws_dep.append([clave, desc, rubro.value, nivel.value, cog, lin])
            wb_dep.save(dep_path)

        return target_path

    def sync_all_excel_files_in_folder(
        self, max_rows_per_file: int = 100_000
    ) -> dict[str, int]:
        """Sincroniza primero el catálogo general (`catalogos/*.xlsx`) y encima aplica la Lista Blanca (`catalogos/autorizados_dependencia/*.xlsx`)."""
        self.ensure_base_excel_exists()
        xlsx_files = sorted(self.catalogos_dir.glob("*.xlsx"))
        dep_xlsx_files = sorted(self.autorizados_dir.glob("*.xlsx"))

        files_processed = 0
        records_upserted = 0

        for excel_path in xlsx_files:
            if excel_path.name.startswith("~$"):
                continue
            count = self._import_single_excel(
                excel_path, is_dependency_whitelist=False, max_rows=max_rows_per_file
            )
            files_processed += 1
            records_upserted += count

        for dep_path in dep_xlsx_files:
            if dep_path.name.startswith("~$"):
                continue
            count = self._import_single_excel(
                dep_path, is_dependency_whitelist=True, max_rows=max_rows_per_file
            )
            files_processed += 1
            records_upserted += count

        return {
            "archivos_procesados": files_processed,
            "claves_sincronizadas": records_upserted,
            "total_en_bd": int(
                self.db.scalar(
                    select(func.count()).select_from(CatalogoSATProdServ)
                )
                or 0
            ),
        }

    def _import_single_excel(
        self,
        excel_path: Path,
        is_dependency_whitelist: bool = False,
        max_rows: int = 100_000,
    ) -> int:
        """Importa un archivo `.xlsx` del SAT o de la Lista Blanca de la Dependencia."""
        wb = load_workbook(filename=excel_path, read_only=True, data_only=True)
        sheet_name = wb.sheetnames[0]
        for candidate in wb.sheetnames:
            if any(
                k in candidate.lower()
                for k in ("autorizado", "claveprodserv", "prodserv", "dependencia")
            ):
                sheet_name = candidate
                break

        ws = wb[sheet_name]
        upserted = 0

        for row in ws.iter_rows(values_only=True):
            if not row or row[0] is None:
                continue

            raw_code = str(row[0]).strip()
            if raw_code.endswith(".0"):
                raw_code = raw_code[:-2]
            if raw_code.isdigit() and len(raw_code) == 7:
                raw_code = raw_code.zfill(8)

            if not CLAVE_8_DIGITS_RE.match(raw_code):
                continue

            descripcion = (
                str(row[1]).strip()
                if len(row) > 1 and row[1]
                else "Sin descripción SAT"
            )
            rubro_default, elegible_default = infer_pocae_rules_from_code(raw_code)
            nivel_default = (
                NivelAutorizacionDependencia.AUTORIZADO
                if elegible_default
                else NivelAutorizacionDependencia.NO_AUTORIZADO
            )
            iva_str: str | None = None
            ieps_str: str | None = None
            similares: str | None = None
            cog_str: str | None = None
            lineamiento_str: str | None = None

            if is_dependency_whitelist and len(row) <= 6:
                # Formato de plantilla_lista_blanca_dependencia_2026.xlsx (6 columnas)
                if len(row) > 2 and row[2]:
                    raw_rubro = str(row[2]).strip().upper()
                    if raw_rubro in ("PERSONAL", "MATERIALES", "SERVICIOS"):
                        rubro_default = RubroGasto(raw_rubro)
                if len(row) > 3 and row[3]:
                    nivel_default = self._parse_nivel_autorizacion(str(row[3]))
                cog_str = str(row[4]).strip() if len(row) > 4 and row[4] else None
                lineamiento_str = (
                    str(row[5]).strip() if len(row) > 5 and row[5] else None
                )
            else:
                # Formato extendido del catálogo general (7 a 9 columnas)
                iva_str = str(row[2]).strip() if len(row) > 2 and row[2] else None
                ieps_str = str(row[3]).strip() if len(row) > 3 and row[3] else None
                similares = str(row[4]).strip() if len(row) > 4 and row[4] else None
                if len(row) > 5 and row[5]:
                    raw_rubro = str(row[5]).strip().upper()
                    if raw_rubro in ("PERSONAL", "MATERIALES", "SERVICIOS"):
                        rubro_default = RubroGasto(raw_rubro)
                if len(row) > 6 and row[6] is not None:
                    nivel_default = self._parse_nivel_autorizacion(str(row[6]))
                if len(row) > 7 and row[7]:
                    cog_str = str(row[7]).strip()
                if len(row) > 8 and row[8]:
                    lineamiento_str = str(row[8]).strip()

            es_elegible = nivel_default != NivelAutorizacionDependencia.NO_AUTORIZADO
            en_lista_blanca = (
                is_dependency_whitelist
                or nivel_default != NivelAutorizacionDependencia.NO_AUTORIZADO
            )

            existing = self.db.get(CatalogoSATProdServ, raw_code)
            if existing is None:
                nuevo = CatalogoSATProdServ(
                    clave_prod_serv=raw_code,
                    descripcion=descripcion,
                    incluye_iva_trasladado=iva_str,
                    incluye_ieps_trasladado=ieps_str,
                    palabras_similares=similares,
                    rubro_pocae=rubro_default,
                    es_elegible_pocae=es_elegible,
                    nivel_autorizacion_dependencia=nivel_default,
                    en_lista_blanca_dependencia=en_lista_blanca,
                    partida_presupuestal_cog=cog_str,
                    lineamiento_normativo=lineamiento_str,
                    vigente_sat=True,
                    fuente_archivo=excel_path.name,
                    actualizado_en=datetime.utcnow(),
                )
                self.db.add(nuevo)
            else:
                existing.descripcion = descripcion
                if iva_str is not None:
                    existing.incluye_iva_trasladado = iva_str
                if ieps_str is not None:
                    existing.incluye_ieps_trasladado = ieps_str
                if similares is not None:
                    existing.palabras_similares = similares
                existing.rubro_pocae = rubro_default
                existing.es_elegible_pocae = es_elegible
                existing.nivel_autorizacion_dependencia = nivel_default
                existing.en_lista_blanca_dependencia = en_lista_blanca
                if cog_str is not None:
                    existing.partida_presupuestal_cog = cog_str
                if lineamiento_str is not None:
                    existing.lineamiento_normativo = lineamiento_str
                existing.fuente_archivo = excel_path.name
                existing.actualizado_en = datetime.utcnow()

            upserted += 1
            if upserted % 1000 == 0:
                self.db.flush()
            if upserted >= max_rows:
                break

        wb.close()
        self.db.commit()
        return upserted

    @staticmethod
    def _parse_nivel_autorizacion(raw_val: str) -> NivelAutorizacionDependencia:
        clean = raw_val.strip().upper()
        if clean in ("NO", "FALSE", "0", "NO ELEGIBLE", "NO_AUTORIZADO", "PROHIBIDO"):
            return NivelAutorizacionDependencia.NO_AUTORIZADO
        if clean in ("REVISION_TECNICA", "AMARILLO", "REVISION", "CONDICIONADO"):
            return NivelAutorizacionDependencia.REVISION_TECNICA
        return NivelAutorizacionDependencia.AUTORIZADO

    def update_clave_authorization(
        self,
        clave_prod_serv: str,
        nivel: NivelAutorizacionDependencia,
        rubro: RubroGasto | None = None,
        partida_cog: str | None = None,
        lineamiento: str | None = None,
    ) -> CatalogoSATProdServ:
        """Permite cambiar en caliente el nivel de autorización de una clave en la Lista Blanca de la Dependencia."""
        clean_code = clave_prod_serv.strip()
        record = self.db.get(CatalogoSATProdServ, clean_code)
        if record is None:
            rubro_inf, _ = infer_pocae_rules_from_code(clean_code)
            record = CatalogoSATProdServ(
                clave_prod_serv=clean_code,
                descripcion="Clave dada de alta manualmente en Lista Blanca de la Dependencia",
                rubro_pocae=rubro or rubro_inf,
                vigente_sat=True,
                fuente_archivo="Consola_Manual_Dependencia",
            )
            self.db.add(record)

        record.nivel_autorizacion_dependencia = nivel
        record.es_elegible_pocae = nivel != NivelAutorizacionDependencia.NO_AUTORIZADO
        record.en_lista_blanca_dependencia = (
            nivel != NivelAutorizacionDependencia.NO_AUTORIZADO
        )
        if rubro is not None:
            record.rubro_pocae = rubro
        if partida_cog is not None:
            record.partida_presupuestal_cog = partida_cog.strip()
        if lineamiento is not None:
            record.lineamiento_normativo = lineamiento.strip()
        record.actualizado_en = datetime.utcnow()
        self.db.commit()
        self.db.refresh(record)
        return record

    def validate_clave_prod_serv(self, clave_prod_serv: str) -> ClaveSATValidationInfo:
        """Valida una `ClaveProdServ` evaluando tanto el Catálogo SAT como la Lista Blanca de la Dependencia."""
        clean_code = clave_prod_serv.strip()
        record = self.db.get(CatalogoSATProdServ, clean_code)
        strict_whitelist = self.is_strict_whitelist_mode_enabled()

        if record is not None:
            es_elegible = (
                record.es_elegible_pocae
                and record.nivel_autorizacion_dependencia
                != NivelAutorizacionDependencia.NO_AUTORIZADO
            )
            if strict_whitelist and not record.en_lista_blanca_dependencia:
                es_elegible = False
                nivel = NivelAutorizacionDependencia.NO_AUTORIZADO
            else:
                nivel = record.nivel_autorizacion_dependencia

            return ClaveSATValidationInfo(
                clave_prod_serv=clean_code,
                existe_en_catalogo_sat=True,
                vigente_sat=record.vigente_sat,
                es_elegible_pocae=es_elegible,
                nivel_autorizacion_dependencia=nivel,
                en_lista_blanca_dependencia=record.en_lista_blanca_dependencia,
                rubro_pocae=record.rubro_pocae,
                descripcion_sat=record.descripcion,
                partida_presupuestal_cog=record.partida_presupuestal_cog,
                lineamiento_normativo=record.lineamiento_normativo,
            )

        rubro_inferido, elegible_inferido = infer_pocae_rules_from_code(clean_code)
        formato_valido = (
            bool(CLAVE_8_DIGITS_RE.match(clean_code)) and clean_code != "00000000"
        )

        # Si el Modo Estricto de Lista Blanca de la Dependencia está activo, cualquier clave no listada es rechazada
        if strict_whitelist:
            return ClaveSATValidationInfo(
                clave_prod_serv=clean_code,
                existe_en_catalogo_sat=False,
                vigente_sat=formato_valido,
                es_elegible_pocae=False,
                nivel_autorizacion_dependencia=NivelAutorizacionDependencia.NO_AUTORIZADO,
                en_lista_blanca_dependencia=False,
                rubro_pocae=rubro_inferido,
                descripcion_sat=(
                    "Clave SAT no incluida en la Lista Blanca Autorizada por la Dependencia (Modo Estricto Activo)"
                ),
            )

        nivel_inf = (
            NivelAutorizacionDependencia.AUTORIZADO
            if (elegible_inferido and formato_valido)
            else NivelAutorizacionDependencia.NO_AUTORIZADO
        )
        return ClaveSATValidationInfo(
            clave_prod_serv=clean_code,
            existe_en_catalogo_sat=False,
            vigente_sat=formato_valido,
            es_elegible_pocae=elegible_inferido and formato_valido,
            nivel_autorizacion_dependencia=nivel_inf,
            en_lista_blanca_dependencia=False,
            rubro_pocae=rubro_inferido,
            descripcion_sat=(
                "Clave con formato SAT válido (pendiente de confirmar en Lista Blanca de la Dependencia)"
                if formato_valido
                else "Clave SAT inexistente o inválida"
            ),
        )
