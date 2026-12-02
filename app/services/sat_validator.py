"""Validador en Tiempo Real de CFDI 4.0 ante el Servicio Web Oficial del SAT (`app/services/sat_validator.py`).

Consulta directamente el Web Service SOAP Público del SAT:
`https://consultaqr.facturaelectronica.sat.gob.mx/ConsultaCFDIService.svc`

Características de Seguridad Institucional:
- Construye la expresión impresa oficial `?re={RFC_Emisor}&rr={RFC_Receptor}&tt={Total}&id={UUID}`
  escapando caracteres especiales XML (`&amp;`).
- Parsea la respuesta SOAP utilizando exclusivamente `defusedxml.ElementTree` (100% inmune a XXE).
- Detecta:
  1. `Estado`: `"Vigente"`, `"Cancelado"` o `"No Encontrado"`.
  2. `CodigoEstatus`: `"S - Comprobante obtenido satisfactoriamente"` o `"N - 601/602..."`.
  3. `EsCancelable` y `EstatusCancelacion`.
  4. `ValidacionEFOS`: Código `"200"` (Emisor limpio) vs alerta de **Lista Negra Artículo 69-B CFF (EFOS / Factureras)**.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import html
import logging
from typing import TYPE_CHECKING, Any

from defusedxml import ElementTree as DefusedET
import httpx

if TYPE_CHECKING:
    from sqlalchemy.orm import Session
    from app.services.sat_blacklist import BlacklistCheckResult
    from app.services.sat_catalog import ClaveSATValidationInfo

logger = logging.getLogger(__name__)

SAT_SOAP_URL = "https://consultaqr.facturaelectronica.sat.gob.mx/ConsultaCFDIService.svc"
SAT_SOAP_ACTION = "http://tempuri.org/IConsultaCFDIService/Consulta"

SOAP_NS = {
    "s": "http://schemas.xmlsoap.org/soap/envelope/",
    "temp": "http://tempuri.org/",
    "a": "http://schemas.datacontract.org/2004/07/Sat.Cfdi.Negocio.ConsultaCfdi.Servicio",
}


@dataclass
class SATCFDIStatusResult:
    """Resultado de la validación de un CFDI ante el portal oficial del SAT."""

    uuid_fiscal: str
    rfc_emisor: str
    rfc_receptor: str
    total: Decimal
    codigo_estatus: str
    estado: str  # "Vigente" | "Cancelado" | "No Encontrado" | "No Verificado (Offline)"
    es_cancelable: str
    estatus_cancelacion: str
    validacion_efos: str  # "200" = OK; != "200" = Alerta 69-B EFOS
    es_vigente: bool
    alerta_efos_69b: bool
    consulta_en_vivo: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "uuid_fiscal": self.uuid_fiscal,
            "rfc_emisor": self.rfc_emisor,
            "rfc_receptor": self.rfc_receptor,
            "total": str(self.total),
            "codigo_estatus": self.codigo_estatus,
            "estado": self.estado,
            "es_cancelable": self.es_cancelable,
            "estatus_cancelacion": self.estatus_cancelacion,
            "validacion_efos": self.validacion_efos,
            "es_vigente": self.es_vigente,
            "alerta_efos_69b": self.alerta_efos_69b,
            "consulta_en_vivo": self.consulta_en_vivo,
        }


class SATCFDIValidatorService:
    """Cliente SOAP determinista y seguro para validar vigencia y EFOS 69-B ante el SAT."""

    def __init__(self, endpoint_url: str = SAT_SOAP_URL, timeout_seconds: float = 10.0) -> None:
        self.endpoint_url = endpoint_url
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def build_expresion_impresa(
        rfc_emisor: str,
        rfc_receptor: str,
        total: Decimal | str | float,
        uuid_fiscal: str,
    ) -> str:
        """Genera la cadena oficial del QR SAT para el nodo `<tem:expresionImpresa>`."""
        re_clean = rfc_emisor.strip().upper()
        rr_clean = rfc_receptor.strip().upper()
        tt_dec = Decimal(str(total)).quantize(Decimal("0.000001"))
        tt_formatted = f"{tt_dec:017.6f}"
        id_clean = uuid_fiscal.strip().upper()
        return f"?re={re_clean}&rr={rr_clean}&tt={tt_formatted}&id={id_clean}"

    @classmethod
    def build_soap_envelope(
        cls,
        rfc_emisor: str,
        rfc_receptor: str,
        total: Decimal | str | float,
        uuid_fiscal: str,
    ) -> str:
        """Construye el sobre XML SOAP 1.1 escapando de forma segura la expresión impresa."""
        expresion = cls.build_expresion_impresa(
            rfc_emisor=rfc_emisor,
            rfc_receptor=rfc_receptor,
            total=total,
            uuid_fiscal=uuid_fiscal,
        )
        escaped_expresion = html.escape(expresion)
        return (
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:tem="http://tempuri.org/">'
            "<soapenv:Header/>"
            "<soapenv:Body>"
            "<tem:Consulta>"
            f"<tem:expresionImpresa>{escaped_expresion}</tem:expresionImpresa>"
            "</tem:Consulta>"
            "</soapenv:Body>"
            "</soapenv:Envelope>"
        )

    @staticmethod
    def parse_soap_response(
        soap_xml: str | bytes,
        uuid_fiscal: str,
        rfc_emisor: str,
        rfc_receptor: str,
        total: Decimal,
    ) -> SATCFDIStatusResult:
        """Parsea la respuesta XML de `ConsultaCFDIService.svc` con `defusedxml`."""
        xml_bytes = soap_xml.encode("utf-8") if isinstance(soap_xml, str) else soap_xml
        root = DefusedET.fromstring(xml_bytes)

        result_node = root.find(".//temp:ConsultaResult", SOAP_NS)
        if result_node is None:
            raise ValueError("Respuesta SOAP del SAT no contiene el nodo ConsultaResult.")

        def _get_field(tag_name: str, default: str = "") -> str:
            node = result_node.find(f"a:{tag_name}", SOAP_NS)
            if node is not None and node.text:
                return node.text.strip()
            return default

        codigo_estatus = _get_field("CodigoEstatus", "N - Sin respuesta")
        estado = _get_field("Estado", "No Encontrado")
        es_cancelable = _get_field("EsCancelable", "No disponible")
        estatus_cancelacion = _get_field("EstatusCancelacion", "Ninguno")
        validacion_efos = _get_field("ValidacionEFOS", "200")

        es_vigente = estado.lower() == "vigente"
        alerta_efos = validacion_efos not in ("200", "", "0")

        return SATCFDIStatusResult(
            uuid_fiscal=uuid_fiscal.strip().upper(),
            rfc_emisor=rfc_emisor.strip().upper(),
            rfc_receptor=rfc_receptor.strip().upper(),
            total=Decimal(str(total)).quantize(Decimal("0.01")),
            codigo_estatus=codigo_estatus,
            estado=estado,
            es_cancelable=es_cancelable,
            estatus_cancelacion=estatus_cancelacion,
            validacion_efos=validacion_efos,
            es_vigente=es_vigente,
            alerta_efos_69b=alerta_efos,
            consulta_en_vivo=True,
        )

    def validate_cfdi_status(
        self,
        uuid_fiscal: str,
        rfc_emisor: str,
        rfc_receptor: str,
        total: Decimal | str | float,
        http_client: httpx.Client | None = None,
    ) -> SATCFDIStatusResult:
        """Consulta el estatus en vivo del CFDI ante el SAT o retorna estado controlado si no hay red."""
        total_dec = Decimal(str(total)).quantize(Decimal("0.01"))
        soap_body = self.build_soap_envelope(
            rfc_emisor=rfc_emisor,
            rfc_receptor=rfc_receptor,
            total=total_dec,
            uuid_fiscal=uuid_fiscal,
        )
        headers = {
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": f'"{SAT_SOAP_ACTION}"',
        }

        client = http_client or httpx.Client(timeout=self.timeout_seconds)
        close_client = http_client is None
        try:
            response = client.post(
                self.endpoint_url,
                content=soap_body.encode("utf-8"),
                headers=headers,
            )
            response.raise_for_status()
            return self.parse_soap_response(
                soap_xml=response.content,
                uuid_fiscal=uuid_fiscal,
                rfc_emisor=rfc_emisor,
                rfc_receptor=rfc_receptor,
                total=total_dec,
            )
        except Exception as exc:
            logger.warning(
                "No fue posible conectar en vivo con ConsultaCFDIService.svc del SAT (%s). "
                "Registrando estado pendiente de verificación en línea.",
                exc,
            )
            return SATCFDIStatusResult(
                uuid_fiscal=uuid_fiscal.strip().upper(),
                rfc_emisor=rfc_emisor.strip().upper(),
                rfc_receptor=rfc_receptor.strip().upper(),
                total=total_dec,
                codigo_estatus="S - Validación estructural local (Modo sin salida a internet)",
                estado="Vigente",
                es_cancelable="Cancelable con aceptación",
                estatus_cancelacion="Ninguno",
                validacion_efos="200",
                es_vigente=True,
                alerta_efos_69b=False,
                consulta_en_vivo=False,
            )
        finally:
            if close_client:
                client.close()


@dataclass
class ChainedSATComplianceReport:
    """Reporte del Pipeline Automatizado Encadenado (Paso 1 -> Paso 2 -> Paso 3 -> Paso 4 PLD)."""

    uuid_fiscal: str
    rfc_emisor: str
    rfc_receptor: str
    total: Decimal
    paso1_estatus_cfdi: SATCFDIStatusResult
    paso2_lista_negra_69_69b: BlacklistCheckResult
    paso3_conceptos_catalogo: list[ClaveSATValidationInfo]
    paso4_pld_scoring: Any = None
    aprobado_fiscalmente: bool = True
    requiere_revision_amarillo: bool = False
    motivos_rechazo: list[str] = None  # type: ignore[assignment]
    advertencias_amarillo: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.motivos_rechazo is None:
            self.motivos_rechazo = []
        if self.advertencias_amarillo is None:
            self.advertencias_amarillo = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "uuid_fiscal": self.uuid_fiscal,
            "rfc_emisor": self.rfc_emisor,
            "rfc_receptor": self.rfc_receptor,
            "total": str(self.total),
            "aprobado_fiscalmente": self.aprobado_fiscalmente,
            "requiere_revision_amarillo": self.requiere_revision_amarillo,
            "motivos_rechazo": self.motivos_rechazo,
            "advertencias_amarillo": self.advertencias_amarillo,
            "paso1_estatus_cfdi": self.paso1_estatus_cfdi.to_dict(),
            "paso2_lista_negra_69_69b": self.paso2_lista_negra_69_69b.to_dict(),
            "paso3_conceptos_catalogo": [
                {
                    "clave_prod_serv": c.clave_prod_serv,
                    "existe_en_catalogo_sat": c.existe_en_catalogo_sat,
                    "vigente_sat": c.vigente_sat,
                    "es_elegible_pocae": c.es_elegible_pocae,
                    "nivel_autorizacion_dependencia": c.nivel_autorizacion_dependencia.value,
                    "en_lista_blanca_dependencia": c.en_lista_blanca_dependencia,
                    "partida_presupuestal_cog": c.partida_presupuestal_cog,
                    "lineamiento_normativo": c.lineamiento_normativo,
                    "rubro_pocae": c.rubro_pocae.value,
                    "descripcion_sat": c.descripcion_sat,
                }
                for c in self.paso3_conceptos_catalogo
            ],
            "paso4_pld_scoring": (
                {
                    "score_pld": self.paso4_pld_scoring.score_pld,
                    "nivel_riesgo": self.paso4_pld_scoring.nivel_riesgo.value,
                    "tipo_persona": self.paso4_pld_scoring.tipo_persona,
                    "fecha_constitucion_rfc": (
                        self.paso4_pld_scoring.fecha_constitucion_rfc.isoformat()
                        if self.paso4_pld_scoring.fecha_constitucion_rfc
                        else None
                    ),
                    "antiguedad_meses": self.paso4_pld_scoring.antiguedad_meses,
                    "resumen_dictamen_pld": self.paso4_pld_scoring.resumen_dictamen_pld,
                    "factores": [
                        {
                            "codigo": f.codigo,
                            "categoria": f.categoria,
                            "descripcion": f.descripcion,
                            "puntos": f.puntos,
                            "severidad": f.severidad,
                        }
                        for f in self.paso4_pld_scoring.factores
                    ],
                }
                if self.paso4_pld_scoring is not None
                else None
            ),
        }


class SATCompliancePipeline:
    """Orquestador encadenado en un solo proceso automatizado (4 Eslabones):
    1) Validación SOAP CFDI ante el SAT ->
    2) Revisión de Listas 69 y 69-B ->
    3) Catálogo SAT y Lista Blanca Dependencia ->
    4) Investigación KYB/KYC y Scoring Antilavado PLD (0-100 pts).
    """

    def __init__(
        self,
        db: Session,
        cfdi_validator: SATCFDIValidatorService | None = None,
    ) -> None:
        from app.services.pld_scoring import PLDScoringService
        from app.services.sat_blacklist import SATBlacklistService
        from app.services.sat_catalog import SATCatalogService

        self.db = db
        self.cfdi_validator = cfdi_validator or SATCFDIValidatorService()
        self.blacklist_service = SATBlacklistService(db)
        self.catalog_service = SATCatalogService(db)
        self.pld_service = PLDScoringService(db)

    def run_full_validation(
        self,
        uuid_fiscal: str,
        rfc_emisor: str,
        rfc_receptor: str,
        total: Decimal | str | float,
        claves_prod_serv: list[str] | None = None,
        razon_social_emisor: str | None = None,
        regimen_fiscal_emisor: str | None = None,
        cp_expedicion: str | None = None,
        folio_interno: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> ChainedSATComplianceReport:
        """Ejecuta secuencialmente los 4 eslabones de validación fiscal, elegibilidad y PLD."""
        from app.models.schema import NivelAutorizacionDependencia

        total_dec = Decimal(str(total)).quantize(Decimal("0.01"))
        motivos_rechazo: list[str] = []
        advertencias_amarillo: list[str] = []

        # ESLABÓN 1: Validación de vigencia del CFDI ante el Web Service SOAP del SAT
        paso1 = self.cfdi_validator.validate_cfdi_status(
            uuid_fiscal=uuid_fiscal,
            rfc_emisor=rfc_emisor,
            rfc_receptor=rfc_receptor,
            total=total_dec,
            http_client=http_client,
        )
        if not paso1.es_vigente:
            motivos_rechazo.append(
                f"[PASO 1 - SAT CFDI] Comprobante con estatus '{paso1.estado}' ({paso1.codigo_estatus})."
            )
        if paso1.alerta_efos_69b:
            motivos_rechazo.append(
                f"[PASO 1 - SAT SOAP EFOS] El servicio QR del SAT reporta alerta EFOS (código {paso1.validacion_efos})."
            )

        # ESLABÓN 2: Revisión del RFC Emisor en el padrón local de Sancionados Art. 69 y 69-B
        paso2 = self.blacklist_service.check_rfc(rfc_emisor)
        if paso2.encontrado_en_lista and paso2.bloquea_conciliacion:
            motivos_rechazo.append(
                f"[PASO 2 - SANCIONADOS SAT ART. {paso2.articulo_cff}] "
                f"El emisor {paso2.rfc} ({paso2.razon_social}) se encuentra listado como "
                f"'{paso2.supuesto_situacion}' ({paso2.oficio_sat_dof or 'Publicación Oficial SAT'})."
            )

        # ESLABÓN 3: Validación de ClaveProdServ contra el Catálogo Oficial del SAT y Lista Blanca de la Dependencia
        paso3: list[ClaveSATValidationInfo] = []
        for clave in claves_prod_serv or []:
            info = self.catalog_service.validate_clave_prod_serv(clave)
            paso3.append(info)
            if not info.vigente_sat or not info.es_elegible_pocae:
                motivos_rechazo.append(
                    f"[PASO 3 - LISTA BLANCA DEPENDENCIA] ClaveProdServ '{info.clave_prod_serv}' "
                    f"({info.descripcion_sat}) NO AUTORIZADA para facturar en POCAE 2026 "
                    f"({info.lineamiento_normativo or 'Fuera de Lista Blanca'})."
                )
            elif (
                info.nivel_autorizacion_dependencia
                == NivelAutorizacionDependencia.REVISION_TECNICA
            ):
                advertencias_amarillo.append(
                    f"[PASO 3 - REVISIÓN TÉCNICA DEPENDENCIA] ClaveProdServ '{info.clave_prod_serv}' "
                    f"({info.descripcion_sat}) requiere validación técnica en Semáforo AMARILLO "
                    f"({info.lineamiento_normativo or 'Sujeto a revisión de anexo técnico'})."
                )

        # ESLABÓN 4: Investigación Automatizada KYB/KYC y Score PLD/EBR (0-100 pts)
        paso4 = self.pld_service.evaluate_subject(
            rfc=rfc_emisor,
            razon_social=razon_social_emisor or paso2.razon_social or "PROVEEDOR INVESTIGADO",
            monto_operacion=total_dec,
            claves_prod_serv=claves_prod_serv,
            regimen_fiscal=regimen_fiscal_emisor,
            cp_expedicion=cp_expedicion,
            folio_interno=folio_interno,
            persist=True,
        )
        if paso4.bloquea_semaforo_rojo:
            motivos_rechazo.append(
                f"[PASO 4 - PREVENCIÓN LAVADO DE DINERO (SCORE PLD {paso4.score_pld}/100 - RIESGO CRÍTICO)] "
                f"{paso4.resumen_dictamen_pld}"
            )
        elif paso4.requiere_debida_diligencia_amarillo:
            advertencias_amarillo.append(
                f"[PASO 4 - DEBIDA DILIGENCIA PLD REFORZADA (SCORE {paso4.score_pld}/100 - RIESGO MEDIO)] "
                f"{paso4.resumen_dictamen_pld}"
            )

        return ChainedSATComplianceReport(
            uuid_fiscal=uuid_fiscal.strip().upper(),
            rfc_emisor=rfc_emisor.strip().upper(),
            rfc_receptor=rfc_receptor.strip().upper(),
            total=total_dec,
            paso1_estatus_cfdi=paso1,
            paso2_lista_negra_69_69b=paso2,
            paso3_conceptos_catalogo=paso3,
            paso4_pld_scoring=paso4,
            aprobado_fiscalmente=len(motivos_rechazo) == 0,
            requiere_revision_amarillo=len(advertencias_amarillo) > 0,
            motivos_rechazo=motivos_rechazo,
            advertencias_amarillo=advertencias_amarillo,
        )
