"""Pruebas unitarias para el motor determinista CFDI 4.0 (`tests/test_cfdi_parser.py`).

Verifica:
1. Parseo 100% determinista de nodos `cfdi:Comprobante`, `cfdi:Emisor`,
   `cfdi:Receptor`, `cfdi:Conceptos`, `cfdi:Impuestos` y `tfd:TimbreFiscalDigital`.
2. Cuadratura aritmética interna: `Subtotal - Descuentos + IVA - Retenciones == Total`.
3. Clasificación automática en `rubro_gasto` (PERSONAL, MATERIALES, SERVICIOS) y
   detección de conceptos no elegibles POCAE.
"""

from decimal import Decimal
import pytest

from app.models.schema import RubroGasto
from app.services.cfdi_parser import (
    CFDI40Parser,
    CFDIArithmeticMismatchError,
    CFDIParseError,
)

SAMPLE_CFDI_40_MATERIALES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cfdi:Comprobante xmlns:cfdi="http://www.sat.gob.mx/cfd/4"
                  xmlns:tfd="http://www.sat.gob.mx/TimbreFiscalDigital"
                  Version="4.0"
                  Serie="A"
                  Folio="1045"
                  Fecha="2026-03-10T14:22:10"
                  SubTotal="10000.00"
                  Descuento="500.00"
                  Moneda="MXN"
                  Total="11020.00"
                  TipoDeComprobante="I"
                  Exportacion="01"
                  LugarExpedicion="06600">
    <cfdi:Emisor Rfc="AAA010101AAA" Nombre="INSUMOS FITOSANITARIOS DEL SUR SA DE CV" RegimenFiscal="601"/>
    <cfdi:Receptor Rfc="SEN960701XXX" Nombre="COMITE ESTATAL DE SANIDAD VEGETAL" DomicilioFiscalReceptor="06600" RegimenFiscalReceptor="603" UsoCFDI="G03"/>
    <cfdi:Conceptos>
        <cfdi:Concepto ClaveProdServ="10191509" Cantidad="10.00" ClaveUnidad="H87" Descripcion="Trampas y feromonas para campaña contra mosca de la fruta" ValorUnitario="1000.00" Importe="10000.00" Descuento="500.00" ObjetoImp="02"/>
    </cfdi:Conceptos>
    <cfdi:Impuestos TotalImpuestosTrasladados="1520.00" TotalImpuestosRetenidos="0.00">
        <cfdi:Traslados>
            <cfdi:Traslado Base="9500.00" Impuesto="002" TipoFactor="Tasa" TasaOCuota="0.160000" Importe="1520.00"/>
        </cfdi:Traslados>
    </cfdi:Impuestos>
    <cfdi:Complemento>
        <tfd:TimbreFiscalDigital Version="1.1" UUID="550E8400-E29B-41D4-A716-446655440000" FechaTimbrado="2026-03-10T14:25:00"/>
    </cfdi:Complemento>
</cfdi:Comprobante>
"""

SAMPLE_CFDI_40_PERSONAL_HONORARIOS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cfdi:Comprobante xmlns:cfdi="http://www.sat.gob.mx/cfd/4"
                  xmlns:tfd="http://www.sat.gob.mx/TimbreFiscalDigital"
                  Version="4.0"
                  Serie="H"
                  Folio="22"
                  Fecha="2026-03-15T10:00:00"
                  SubTotal="20000.00"
                  Descuento="0.00"
                  Moneda="MXN"
                  Total="19066.67"
                  TipoDeComprobante="I"
                  Exportacion="01"
                  LugarExpedicion="64000">
    <cfdi:Emisor Rfc="GODE561231GR8" Nombre="EDUARDO GOMEZ PROFESIONAL FITOSANITARIO" RegimenFiscal="612"/>
    <cfdi:Receptor Rfc="SEN960701XXX" Nombre="COMITE ESTATAL DE SANIDAD VEGETAL" DomicilioFiscalReceptor="64000" RegimenFiscalReceptor="603" UsoCFDI="G03"/>
    <cfdi:Conceptos>
        <cfdi:Concepto ClaveProdServ="80111600" Cantidad="1.00" ClaveUnidad="E48" Descripcion="Servicios técnicos de personal profesional en campo" ValorUnitario="20000.00" Importe="20000.00" ObjetoImp="02"/>
    </cfdi:Conceptos>
    <cfdi:Impuestos TotalImpuestosTrasladados="3200.00" TotalImpuestosRetenidos="4133.33">
        <cfdi:Retenciones>
            <cfdi:Retencion Impuesto="001" Importe="2000.00"/>
            <cfdi:Retencion Impuesto="002" Importe="2133.33"/>
        </cfdi:Retenciones>
        <cfdi:Traslados>
            <cfdi:Traslado Base="20000.00" Impuesto="002" TipoFactor="Tasa" TasaOCuota="0.160000" Importe="3200.00"/>
        </cfdi:Traslados>
    </cfdi:Impuestos>
    <cfdi:Complemento>
        <tfd:TimbreFiscalDigital Version="1.1" UUID="111E8400-E29B-41D4-A716-446655440111" FechaTimbrado="2026-03-15T10:01:00"/>
    </cfdi:Complemento>
</cfdi:Comprobante>
"""


def test_parse_valid_cfdi_40_materiales_and_arithmetic() -> None:
    parser = CFDI40Parser()
    result = parser.parse_xml_bytes(SAMPLE_CFDI_40_MATERIALES_XML, strict_arithmetic=True)

    assert result.uuid_fiscal == "550E8400-E29B-41D4-A716-446655440000"
    assert result.rfc_emisor == "AAA010101AAA"
    assert result.subtotal == Decimal("10000.00")
    assert result.descuento == Decimal("500.00")
    assert result.iva == Decimal("1520.00")
    assert result.retenciones == Decimal("0.00")
    assert result.total == Decimal("11020.00")
    assert result.cuadratura_valida is True
    assert result.diferencia_aritmetica == Decimal("0.00")
    assert result.rubro_gasto == RubroGasto.MATERIALES
    assert result.tiene_conceptos_no_elegibles is False


def test_parse_cfdi_40_with_retenciones_and_personal_classification() -> None:
    parser = CFDI40Parser()
    result = parser.parse_xml_bytes(SAMPLE_CFDI_40_PERSONAL_HONORARIOS_XML, strict_arithmetic=True)

    # 20000.00 - 0.00 + 3200.00 - 4133.33 = 19066.67
    assert result.cuadratura_valida is True
    assert result.total == Decimal("19066.67")
    assert result.rubro_gasto == RubroGasto.PERSONAL


def test_detect_arithmetic_mismatch_in_cfdi() -> None:
    broken_xml = SAMPLE_CFDI_40_MATERIALES_XML.replace('Total="11020.00"', 'Total="12500.00"')
    parser = CFDI40Parser()

    parsed = parser.parse_xml_bytes(broken_xml, strict_arithmetic=False)
    assert parsed.cuadratura_valida is False
    assert parsed.diferencia_aritmetica == Decimal("1480.00")

    with pytest.raises(CFDIArithmeticMismatchError):
        parser.parse_xml_bytes(broken_xml, strict_arithmetic=True)


def test_detect_non_eligible_pocae_concept() -> None:
    non_eligible_xml = SAMPLE_CFDI_40_MATERIALES_XML.replace(
        'ClaveProdServ="10191509"', 'ClaveProdServ="50202201"'
    )
    parser = CFDI40Parser()
    result = parser.parse_xml_bytes(non_eligible_xml)
    assert result.tiene_conceptos_no_elegibles is True
    assert result.conceptos[0].es_elegible_pocae is False


def test_reject_unsupported_cfdi_version() -> None:
    cfdi_33_xml = SAMPLE_CFDI_40_MATERIALES_XML.replace('Version="4.0"', 'Version="3.3"')
    parser = CFDI40Parser()
    with pytest.raises(CFDIParseError, match="Versión de CFDI no soportada"):
        parser.parse_xml_bytes(cfdi_33_xml)


def test_sat_soap_validator_parses_vigente_cancelado_and_efos() -> None:
    from app.services.sat_validator import SATCFDIValidatorService

    sample_soap_vigente = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
        <s:Body>
            <ConsultaResponse xmlns="http://tempuri.org/">
                <ConsultaResult xmlns:a="http://schemas.datacontract.org/2004/07/Sat.Cfdi.Negocio.ConsultaCfdi.Servicio"
                                xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
                    <a:CodigoEstatus>S - Comprobante obtenido satisfactoriamente.</a:CodigoEstatus>
                    <a:EsCancelable>Cancelable con aceptación</a:EsCancelable>
                    <a:Estado>Vigente</a:Estado>
                    <a:EstatusCancelacion>Ninguno</a:EstatusCancelacion>
                    <a:ValidacionEFOS>200</a:ValidacionEFOS>
                </ConsultaResult>
            </ConsultaResponse>
        </s:Body>
    </s:Envelope>"""

    res_ok = SATCFDIValidatorService.parse_soap_response(
        soap_xml=sample_soap_vigente,
        uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
        rfc_emisor="AAA010101AAA",
        rfc_receptor="SEN960701XXX",
        total=Decimal("11020.00"),
    )
    assert res_ok.es_vigente is True
    assert res_ok.estado == "Vigente"
    assert res_ok.alerta_efos_69b is False

    sample_soap_cancelado_efos = sample_soap_vigente.replace(
        "<a:Estado>Vigente</a:Estado>", "<a:Estado>Cancelado</a:Estado>"
    ).replace("<a:ValidacionEFOS>200</a:ValidacionEFOS>", "<a:ValidacionEFOS>100</a:ValidacionEFOS>")

    res_bad = SATCFDIValidatorService.parse_soap_response(
        soap_xml=sample_soap_cancelado_efos,
        uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
        rfc_emisor="AAA010101AAA",
        rfc_receptor="SEN960701XXX",
        total=Decimal("11020.00"),
    )
    assert res_bad.es_vigente is False
    assert res_bad.estado == "Cancelado"
    assert res_bad.alerta_efos_69b is True


def test_sat_catalog_excel_sync_and_validation(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database import Base
    from app.services.sat_catalog import SATCatalogService

    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionTesting = sessionmaker(bind=engine, expire_on_commit=False)

    with SessionTesting() as db:
        service = SATCatalogService(db, catalogos_dir=tmp_path)
        stats = service.sync_all_excel_files_in_folder()
        assert stats["archivos_procesados"] == 1
        assert stats["claves_sincronizadas"] >= 15

        val_trampas = service.validate_clave_prod_serv("10191509")
        assert val_trampas.existe_en_catalogo_sat is True
        assert val_trampas.es_elegible_pocae is True
        assert val_trampas.rubro_pocae == RubroGasto.MATERIALES

        val_alcohol = service.validate_clave_prod_serv("50202201")
        assert val_alcohol.existe_en_catalogo_sat is True
        assert val_alcohol.es_elegible_pocae is False


def test_chained_sat_compliance_pipeline_blocks_69b_and_69(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database import Base
    from app.services.sat_blacklist import SATBlacklistService
    from app.services.sat_catalog import SATCatalogService
    from app.services.sat_validator import SATCompliancePipeline

    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionTesting = sessionmaker(bind=engine, expire_on_commit=False)

    with SessionTesting() as db:
        SATCatalogService(db, catalogos_dir=tmp_path).sync_all_excel_files_in_folder()
        SATBlacklistService(db, listas_dir=tmp_path).sync_from_local_csv_folder()

        pipeline = SATCompliancePipeline(db)

        # Caso 1: Emisor limpio (AAA010101AAA) y ClaveProdServ elegible (10191509) -> Aprobado
        rep_ok = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="AAA010101AAA",
            rfc_receptor="SEN960701XXX",
            total="185400.00",
            claves_prod_serv=["10191509"],
        )
        assert rep_ok.aprobado_fiscalmente is True
        assert rep_ok.paso2_lista_negra_69_69b.encontrado_en_lista is False
        assert len(rep_ok.motivos_rechazo) == 0

        # Caso 2: Emisor en Lista 69-B Definitivo (EFO18010169B) -> Rechazado automáticamente en Paso 2
        rep_efo = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="EFO18010169B",
            rfc_receptor="SEN960701XXX",
            total="185400.00",
            claves_prod_serv=["10191509"],
        )
        assert rep_efo.aprobado_fiscalmente is False
        assert rep_efo.paso2_lista_negra_69_69b.encontrado_en_lista is True
        assert rep_efo.paso2_lista_negra_69_69b.articulo_cff == "69-B"
        assert rep_efo.paso2_lista_negra_69_69b.bloquea_conciliacion is True
        assert any("PASO 2 - SANCIONADOS SAT ART. 69-B" in m for m in rep_efo.motivos_rechazo)

        # Caso 3: Emisor en Lista 69 No Localizado (NLO200310AB1) -> Rechazado en Paso 2
        rep_69 = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="NLO200310AB1",
            rfc_receptor="SEN960701XXX",
            total="50000.00",
            claves_prod_serv=["10191509"],
        )
        assert rep_69.aprobado_fiscalmente is False
        assert rep_69.paso2_lista_negra_69_69b.supuesto_situacion == "No Localizado"

        # Caso 4: Emisor Desvirtuado (DES150410OK1) -> Encontrado pero NO bloquea conciliación
        rep_desv = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="DES150410OK1",
            rfc_receptor="SEN960701XXX",
            total="50000.00",
            claves_prod_serv=["10191509"],
        )
        assert rep_desv.paso2_lista_negra_69_69b.encontrado_en_lista is True
        assert rep_desv.paso2_lista_negra_69_69b.bloquea_conciliacion is False
        assert rep_desv.aprobado_fiscalmente is True

        # Caso 5: Eslabón 3 - Clave condicionada a Revisión Técnica (43211503 - Laptops) -> AMARILLO
        rep_rev = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="AAA010101AAA",
            rfc_receptor="SEN960701XXX",
            total="28500.00",
            claves_prod_serv=["43211503"],
        )
        assert rep_rev.aprobado_fiscalmente is True
        assert rep_rev.requiere_revision_amarillo is True
        assert len(rep_rev.advertencias_amarillo) >= 1
        assert any("PASO 3 - REVISIÓN TÉCNICA DEPENDENCIA" in a for a in rep_rev.advertencias_amarillo)

        # Caso 6: Eslabón 4 PLD - Empresa de reciente creación (< 6 meses: ASN260115AB9) + Monto redondo -> Riesgo MEDIO (55/100 -> AMARILLO)
        rep_pld_medio = pipeline.run_full_validation(
            uuid_fiscal="550E8400-E29B-41D4-A716-446655440000",
            rfc_emisor="ASN260115AB9",
            rfc_receptor="SEN960701XXX",
            total="90000.00",
            claves_prod_serv=["10191509"],
        )
        assert rep_pld_medio.paso4_pld_scoring.score_pld == 55
        assert rep_pld_medio.paso4_pld_scoring.alerta_empresa_reciente is True
        assert rep_pld_medio.requiere_revision_amarillo is True

        # Caso 7: Mitigación PLD con Opinión 32-D + Beneficiario Controlador reduce el Score PLD en -25 pts (55 -> 30)
        from app.services.pld_scoring import PLDScoringService

        pld_srv = PLDScoringService(db)
        exp_mit = pld_srv.update_due_diligence_status(
            rfc="ASN260115AB9",
            opinion_32d_positiva=True,
            beneficiario_controlador_identificado=True,
        )
        assert exp_mit is not None
        assert exp_mit.score_pld == 30


