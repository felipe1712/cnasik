"""Motor determinista de parseo y validación de CFDI 4.0 XML (`services/cfdi_parser.py`).

Principios operativos:
- 100% determinista: cero llamadas a LLMs o APIs externas.
- Blindado contra ataques XXE y Billion Laughs usando `defusedxml.ElementTree`.
- Valida cuadratura aritmética interna:
  `Subtotal - Descuentos + IVA - Retenciones == Total`
- Clasifica automáticamente el `rubro_gasto` (PERSONAL, MATERIALES, SERVICIOS)
  y detecta conceptos no elegibles frente al catálogo normado del POCAE 2026.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from app.models.schema import RubroGasto

CFDI_40_NS = "http://www.sat.gob.mx/cfd/4"
TFD_11_NS = "http://www.sat.gob.mx/TimbreFiscalDigital"

NAMESPACES = {
    "cfdi": CFDI_40_NS,
    "tfd": TFD_11_NS,
}

# Catálogo normado POCAE 2026 basado en prefijos de ClaveProdServ del SAT (8 dígitos)
POCAE_PERSONAL_PREFIXES = (
    "8011",  # Servicios de recursos humanos, honorarios asimilados, nómina técnica
    "841115",  # Servicios contables/administrativos de nómina
    "9315",  # Administración y finanzas públicas / personal operativo
)

POCAE_MATERIALES_PREFIXES = (
    "10",  # Material biológico, insumos agropecuarios, trampas y atrayentes
    "12",  # Compuestos químicos, reactivos de laboratorio, plaguicidas autorizados
    "14",  # Papel y materiales de oficina de campo
    "15",  # Combustibles, lubricantes y aditivos para parque vehicular oficial
    "24",  # Envases y material de muestreo fitosanitario/zoosanitario
    "27",  # Herramientas menores de campo
    "31",  # Componentes de manufactura y sujeción
    "41",  # Equipos y suministros de laboratorio, medición y diagnóstico
    "42",  # Instrumental veterinario y sanitario
    "44",  # Suministros de oficina
    "46",  # Equipo de seguridad y protección personal (EPP) de campo
    "47",  # Insumos de limpieza y bioseguridad
)

POCAE_SERVICIOS_PREFIXES = (
    "72",  # Mantenimiento de instalaciones sanitarias y puntos de verificación
    "73",  # Servicios de apoyo industrial y calibración
    "76",  # Servicios de descontaminación y disposición de residuos biológicos
    "77",  # Servicios de diagnóstico ambiental y sanitario
    "78",  # Transporte, fletes, peajes y traslado de muestras/personal
    "80",  # Servicios de gestión y profesionales autorizados
    "81",  # Servicios de análisis de laboratorio, ingeniería e TI
    "82",  # Impresión de material de divulgación sanitaria
    "83",  # Servicios públicos (energía, telecomunicaciones en casetas)
    "84",  # Seguros de parque vehicular oficial y servicios financieros
    "90",  # Servicios de viajes, hospedaje y alimentación (viáticos oficiales)
)

# Claves explícitamente NO ELEGIBLES en el programa POCAE 2026
POCAE_NON_ELIGIBLE_PREFIXES = (
    "502022",  # Bebidas alcohólicas
    "5021",    # Tabaco y productos derivados
    "54",      # Joyería, relojería y artículos de lujo
    "6014",    # Juguetes y juegos recreativos
    "901118",  #Habitaciones de lujo / resorts no autorizados
    "901216",  # Entretenimiento y espectáculos
)


class CFDIParseError(ValueError):
    """Error estructural o de seguridad al parsear un archivo XML CFDI 4.0."""


class CFDIArithmeticMismatchError(ValueError):
    """Error cuando la cuadratura aritmética interna del CFDI no coincide."""


@dataclass
class ConceptoCFDI:
    """Representación estructurada de un nodo `cfdi:Concepto`."""

    clave_prod_serv: str
    descripcion: str
    cantidad: Decimal
    valor_unitario: Decimal
    importe: Decimal
    descuento: Decimal = Decimal("0.00")
    es_elegible_pocae: bool = True


@dataclass
class ParsedCFDI:
    """Resultado completo y determinista del análisis de un CFDI 4.0 XML."""

    uuid_fiscal: str
    version: str
    serie: str
    folio: str
    fecha_emision: date
    tipo_de_comprobante: str
    moneda: str
    rfc_emisor: str
    nombre_emisor: str
    regimen_fiscal_emisor: str
    rfc_receptor: str
    nombre_receptor: str
    uso_cfdi: str
    subtotal: Decimal
    descuento: Decimal
    iva: Decimal
    retenciones: Decimal
    total: Decimal
    cuadratura_valida: bool
    diferencia_aritmetica: Decimal
    rubro_gasto: RubroGasto
    tiene_conceptos_no_elegibles: bool
    conceptos: list[ConceptoCFDI] = field(default_factory=list)
    datos_crudos_json: dict[str, Any] = field(default_factory=dict)


def _to_decimal(raw_value: str | None, default: str = "0.00") -> Decimal:
    """Convierte cadenas numéricas XML a `Decimal` redondeado a 2 decimales."""
    if raw_value is None or raw_value.strip() == "":
        return Decimal(default)
    try:
        return Decimal(raw_value.strip()).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError) as exc:
        raise CFDIParseError(f"Valor numérico inválido en CFDI: {raw_value!r}") from exc


def classify_clave_prod_serv(
    claves: list[str], tipo_comprobante: str = "I"
) -> tuple[RubroGasto, bool]:
    """Clasifica una lista de `ClaveProdServ` del SAT en el rubro POCAE y evalúa elegibilidad.

    Retorna `(RubroGasto, tiene_conceptos_no_elegibles)`.
    """
    if tipo_comprobante.upper() == "N":
        return RubroGasto.PERSONAL, False

    has_non_eligible = False
    scores: dict[RubroGasto, int] = {
        RubroGasto.PERSONAL: 0,
        RubroGasto.MATERIALES: 0,
        RubroGasto.SERVICIOS: 0,
    }

    for raw_code in claves:
        code = raw_code.strip()
        if any(code.startswith(p) for p in POCAE_NON_ELIGIBLE_PREFIXES):
            has_non_eligible = True

        if any(code.startswith(p) for p in POCAE_PERSONAL_PREFIXES):
            scores[RubroGasto.PERSONAL] += 1
        elif any(code.startswith(p) for p in POCAE_MATERIALES_PREFIXES):
            scores[RubroGasto.MATERIALES] += 1
        elif any(code.startswith(p) for p in POCAE_SERVICIOS_PREFIXES):
            scores[RubroGasto.SERVICIOS] += 1
        else:
            # Por convención SAT: divisiones 10-60 son bienes/materiales, 70-94 son servicios
            if code[:2].isdigit() and int(code[:2]) < 65:
                scores[RubroGasto.MATERIALES] += 1
            else:
                scores[RubroGasto.SERVICIOS] += 1

    # Selección determinista del rubro predominante
    dominant = max(scores.items(), key=lambda item: item[1])[0]
    return dominant, has_non_eligible


class CFDI40Parser:
    """Parser determinista de CFDI 4.0 XML seguro contra XXE."""

    ARITHMETIC_TOLERANCE = Decimal("0.01")

    def parse_xml_bytes(
        self, xml_content: bytes | str, strict_arithmetic: bool = False
    ) -> ParsedCFDI:
        """Parsea y valida un archivo XML CFDI 4.0 desde bytes o string."""
        if isinstance(xml_content, str):
            xml_bytes = xml_content.encode("utf-8")
        else:
            xml_bytes = xml_content

        try:
            root = DefusedET.fromstring(xml_bytes)
        except DefusedXmlException as exc:
            raise CFDIParseError(
                f"Intento de ataque XML (XXE / Entidades Externas) bloqueado: {exc}"
            ) from exc
        except Exception as exc:
            raise CFDIParseError(f"XML mal formado o corrupto: {exc}") from exc

        if not root.tag.endswith("Comprobante"):
            raise CFDIParseError("El nodo raíz no corresponde a cfdi:Comprobante.")

        version = root.attrib.get("Version", "")
        if version != "4.0":
            raise CFDIParseError(f"Versión de CFDI no soportada ({version!r}). Se requiere '4.0'.")

        serie = root.attrib.get("Serie", "")
        folio = root.attrib.get("Folio", "")
        tipo_comprobante = root.attrib.get("TipoDeComprobante", "I")
        moneda = root.attrib.get("Moneda", "MXN")

        raw_fecha = root.attrib.get("Fecha", "")
        try:
            fecha_emision = datetime.fromisoformat(raw_fecha).date()
        except ValueError as exc:
            raise CFDIParseError(f"Fecha de emisión inválida en CFDI: {raw_fecha!r}") from exc

        subtotal = _to_decimal(root.attrib.get("SubTotal"), "0.00")
        descuento = _to_decimal(root.attrib.get("Descuento"), "0.00")
        total = _to_decimal(root.attrib.get("Total"), "0.00")

        emisor_node = root.find("cfdi:Emisor", NAMESPACES)
        if emisor_node is None:
            raise CFDIParseError("El CFDI no contiene el nodo obligatorio cfdi:Emisor.")
        rfc_emisor = emisor_node.attrib.get("Rfc", "").strip().upper()
        nombre_emisor = emisor_node.attrib.get("Nombre", "").strip()
        regimen_emisor = emisor_node.attrib.get("RegimenFiscal", "").strip()
        if not rfc_emisor:
            raise CFDIParseError("El nodo cfdi:Emisor carece de atributo Rfc.")

        receptor_node = root.find("cfdi:Receptor", NAMESPACES)
        if receptor_node is None:
            raise CFDIParseError("El CFDI no contiene el nodo obligatorio cfdi:Receptor.")
        rfc_receptor = receptor_node.attrib.get("Rfc", "").strip().upper()
        nombre_receptor = receptor_node.attrib.get("Nombre", "").strip()
        uso_cfdi = receptor_node.attrib.get("UsoCFDI", "").strip()

        conceptos_parent = root.find("cfdi:Conceptos", NAMESPACES)
        if conceptos_parent is None:
            raise CFDIParseError("El CFDI no contiene el nodo obligatorio cfdi:Conceptos.")

        conceptos_list: list[ConceptoCFDI] = []
        claves_sat: list[str] = []
        for c_node in conceptos_parent.findall("cfdi:Concepto", NAMESPACES):
            clave = c_node.attrib.get("ClaveProdServ", "01010101").strip()
            claves_sat.append(clave)
            es_elegible = not any(clave.startswith(p) for p in POCAE_NON_ELIGIBLE_PREFIXES)
            conceptos_list.append(
                ConceptoCFDI(
                    clave_prod_serv=clave,
                    descripcion=c_node.attrib.get("Descripcion", "").strip(),
                    cantidad=_to_decimal(c_node.attrib.get("Cantidad"), "1.00"),
                    valor_unitario=_to_decimal(c_node.attrib.get("ValorUnitario"), "0.00"),
                    importe=_to_decimal(c_node.attrib.get("Importe"), "0.00"),
                    descuento=_to_decimal(c_node.attrib.get("Descuento"), "0.00"),
                    es_elegible_pocae=es_elegible,
                )
            )

        if not conceptos_list:
            raise CFDIParseError("El nodo cfdi:Conceptos no contiene ningún cfdi:Concepto.")

        # Impuestos globales (nivel Comprobante) o suma de Impuestos por Concepto
        impuestos_node = root.find("cfdi:Impuestos", NAMESPACES)
        iva_trasladado = Decimal("0.00")
        total_retenciones = Decimal("0.00")

        if impuestos_node is not None:
            if "TotalImpuestosTrasladados" in impuestos_node.attrib:
                iva_trasladado = _to_decimal(
                    impuestos_node.attrib.get("TotalImpuestosTrasladados"), "0.00"
                )
            else:
                for tras in impuestos_node.findall(
                    "cfdi:Traslados/cfdi:Traslado", NAMESPACES
                ):
                    if tras.attrib.get("TipoFactor") != "Exento":
                        iva_trasladado += _to_decimal(tras.attrib.get("Importe"), "0.00")

            if "TotalImpuestosRetenidos" in impuestos_node.attrib:
                total_retenciones = _to_decimal(
                    impuestos_node.attrib.get("TotalImpuestosRetenidos"), "0.00"
                )
            else:
                for ret in impuestos_node.findall(
                    "cfdi:Retenciones/cfdi:Retencion", NAMESPACES
                ):
                    total_retenciones += _to_decimal(ret.attrib.get("Importe"), "0.00")

        # Timbre Fiscal Digital (UUID)
        tfd_node = root.find("cfdi:Complemento/tfd:TimbreFiscalDigital", NAMESPACES)
        uuid_fiscal = ""
        if tfd_node is not None:
            uuid_fiscal = tfd_node.attrib.get("UUID", "").strip().upper()
        if not uuid_fiscal:
            raise CFDIParseError(
                "El CFDI no contiene TimbreFiscalDigital con UUID válido."
            )

        # Cuadratura Aritmética: Subtotal - Descuentos + IVA - Retenciones == Total
        expected_total = (subtotal - descuento + iva_trasladado - total_retenciones).quantize(
            Decimal("0.01")
        )
        diferencia = abs(expected_total - total).quantize(Decimal("0.01"))
        cuadratura_valida = diferencia <= self.ARITHMETIC_TOLERANCE

        if strict_arithmetic and not cuadratura_valida:
            raise CFDIArithmeticMismatchError(
                f"Descuadre aritmético en CFDI {uuid_fiscal}: "
                f"Esperado={expected_total}, Declarado={total}, Diferencia={diferencia}"
            )

        rubro_gasto, tiene_no_elegibles = classify_clave_prod_serv(
            claves_sat, tipo_comprobante=tipo_comprobante
        )

        datos_crudos = {
            "uuid_fiscal": uuid_fiscal,
            "version": version,
            "serie": serie,
            "folio": folio,
            "fecha_emision": fecha_emision.isoformat(),
            "tipo_comprobante": tipo_comprobante,
            "moneda": moneda,
            "emisor": {
                "nombre": nombre_emisor,
                "regimen_fiscal": regimen_emisor,
            },
            "receptor": {
                "rfc": rfc_receptor,
                "nombre": nombre_receptor,
                "uso_cfdi": uso_cfdi,
            },
            "totales": {
                "subtotal": str(subtotal),
                "descuento": str(descuento),
                "iva": str(iva_trasladado),
                "retenciones": str(total_retenciones),
                "total": str(total),
                "expected_total": str(expected_total),
                "diferencia_aritmetica": str(diferencia),
                "cuadratura_valida": cuadratura_valida,
            },
            "clasificacion_pocae": {
                "rubro_gasto": rubro_gasto.value,
                "tiene_conceptos_no_elegibles": tiene_no_elegibles,
            },
            "conceptos": [
                {
                    "clave_prod_serv": c.clave_prod_serv,
                    "descripcion": c.descripcion,
                    "cantidad": str(c.cantidad),
                    "valor_unitario": str(c.valor_unitario),
                    "importe": str(c.importe),
                    "descuento": str(c.descuento),
                    "es_elegible_pocae": c.es_elegible_pocae,
                }
                for c in conceptos_list
            ],
        }

        return ParsedCFDI(
            uuid_fiscal=uuid_fiscal,
            version=version,
            serie=serie,
            folio=folio,
            fecha_emision=fecha_emision,
            tipo_de_comprobante=tipo_comprobante,
            moneda=moneda,
            rfc_emisor=rfc_emisor,
            nombre_emisor=nombre_emisor,
            regimen_fiscal_emisor=regimen_emisor,
            rfc_receptor=rfc_receptor,
            nombre_receptor=nombre_receptor,
            uso_cfdi=uso_cfdi,
            subtotal=subtotal,
            descuento=descuento,
            iva=iva_trasladado,
            retenciones=total_retenciones,
            total=total,
            cuadratura_valida=cuadratura_valida,
            diferencia_aritmetica=diferencia,
            rubro_gasto=rubro_gasto,
            tiene_conceptos_no_elegibles=tiene_no_elegibles,
            conceptos=conceptos_list,
            datos_crudos_json=datos_crudos,
        )
