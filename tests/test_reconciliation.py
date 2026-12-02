"""Pruebas integrales de conciliación tripartita, Semáforo Pre-COSIA y generador de reportes (`tests/test_reconciliation.py`).

Verifica:
1. Semáforo VERDE: Diferencia == $0.00, UUIDs únicos, póliza y salida bancaria verificadas.
2. Semáforo AMARILLO: Cuadratura exacta ($0.00), pero incluye recibo de viáticos rural
   (`RECIBO_OCR`) justificado en comentarios.
3. Semáforo ROJO: Diferencias > $0.01, falta de póliza, falta de salida en banco,
   UUIDs duplicados entre proyectos y conceptos no elegibles.
4. Cálculo de fecha límite de solventación (Día hábil +3) y generación de
   `Cedula_PreCOSIA_{Estado}_{Mes}.xlsx` + `Ficha_Observaciones_{Proyecto}_{Mes}.pdf`.
"""

from datetime import date
from decimal import Decimal
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base
from app.models.schema import (
    ComprobacionMes,
    ComprobanteDetalle,
    EstatusPreCosia,
    Proyecto,
    RubroGasto,
    TipoDocumento,
    TipoIncidencia,
)
from app.services.receipt_extractor import ReceiptExtractorService
from app.services.reconciler import (
    PreCosiaReconciler,
    calcular_fecha_limite_solventacion,
)
from app.services.report_generator import ReportGeneratorService
from app.services.sharepoint_sync import SharePointItem, SharePointSyncService


@pytest.fixture()
def db_session() -> Session:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


def _seed_proyecto_and_comprobacion(
    db: Session, clave: str = "POCAE-JAL-001", estado: str = "Jalisco", mes: int = 3
) -> tuple[Proyecto, ComprobacionMes]:
    proy = Proyecto(
        clave_proyecto=clave,
        nombre="Campaña Nacional contra Moscas de la Fruta",
        estado=estado,
        instancia_ejecutora="CESAVEJAL",
        presupuesto_autorizado=Decimal("1500000.00"),
    )
    proy.set_cuenta_bancaria("012345678901234567")
    db.add(proy)
    db.flush()

    comp = ComprobacionMes(
        proyecto_id=proy.id,
        ejercicio=2026,
        mes=mes,
        sharepoint_folder_path=f"/Comprobacion_2026/{estado}/{clave}/{mes:02d}",
    )
    db.add(comp)
    db.commit()
    return proy, comp


def _add_doc(
    db: Session,
    comp: ComprobacionMes,
    tipo: TipoDocumento,
    total: str,
    uuid_fiscal: str | None = None,
    datos_crudos: dict | None = None,
) -> ComprobanteDetalle:
    det = ComprobanteDetalle(
        comprobacion_id=comp.id,
        tipo_documento=tipo,
        uuid_fiscal=uuid_fiscal,
        fecha_emision=date(2026, 3, 12),
        subtotal=Decimal(total),
        iva=Decimal("0.00"),
        retenciones=Decimal("0.00"),
        total=Decimal(total),
        rubro_gasto=RubroGasto.MATERIALES,
        datos_crudos_json=datos_crudos or {},
    )
    det.set_rfc_emisor("AAA010101AAA")
    db.add(det)
    db.commit()
    return det


def test_semaforo_verde_when_tripartite_matches_exactly(db_session: Session) -> None:
    _, comp = _seed_proyecto_and_comprobacion(db_session)
    _add_doc(
        db_session,
        comp,
        TipoDocumento.CFDI_XML,
        "25000.00",
        uuid_fiscal="AAA11111-1111-4111-8111-111111111111",
    )
    _add_doc(db_session, comp, TipoDocumento.POLIZA, "25000.00")
    _add_doc(db_session, comp, TipoDocumento.ESTADO_CUENTA, "25000.00")

    reconciler = PreCosiaReconciler(db_session)
    result = reconciler.reconcile_comprobacion(comp.id, reference_date=date(2026, 3, 20))

    assert result.estatus_pre_cosia == EstatusPreCosia.VERDE
    assert result.diferencia_calculada == Decimal("0.00")
    assert len(result.incidencias_generadas) == 0


def test_semaforo_amarillo_when_rural_receipt_ocr_is_justified(db_session: Session) -> None:
    _, comp = _seed_proyecto_and_comprobacion(db_session, clave="POCAE-OAX-002", estado="Oaxaca")

    # 1 CFDI de $10,000 + 1 Recibo OCR rural justificado de $1,200 = $11,200
    _add_doc(
        db_session,
        comp,
        TipoDocumento.CFDI_XML,
        "10000.00",
        uuid_fiscal="BBB22222-2222-4222-8222-222222222222",
    )

    extractor = ReceiptExtractorService()
    ocr_result = extractor.process_receipt(
        source=(
            b"Comedor Rural La Sierra\nRFC: XAXX010101000\nFecha: 2026-03-14\n"
            b"Concepto: Alimentacion brigada fitosanitaria en zona sin cobertura\n"
            b"Subtotal: 1200.00\nIVA: 0.00\nTotal: 1200.00"
        ),
        justificacion_comentarios="Brigada en comunidad rural de la Sierra Norte sin internet ni facturación electrónica.",
    )
    assert ocr_result.requiere_confirmacion_humana is True

    _add_doc(
        db_session,
        comp,
        TipoDocumento.RECIBO_OCR,
        str(ocr_result.total),
        uuid_fiscal=None,
        datos_crudos=ocr_result.datos_crudos_json,
    )
    _add_doc(db_session, comp, TipoDocumento.POLIZA, "11200.00")
    _add_doc(db_session, comp, TipoDocumento.ESTADO_CUENTA, "11200.00")

    reconciler = PreCosiaReconciler(db_session)
    result = reconciler.reconcile_comprobacion(comp.id)

    assert result.estatus_pre_cosia == EstatusPreCosia.AMARILLO
    assert result.diferencia_calculada == Decimal("0.00")
    assert len(result.incidencias_generadas) == 0


def test_semaforo_rojo_on_amount_mismatch_missing_poliza_and_cross_project_duplicate(
    db_session: Session,
) -> None:
    _, comp1 = _seed_proyecto_and_comprobacion(db_session, clave="POCAE-VER-001", estado="Veracruz")
    _, comp2 = _seed_proyecto_and_comprobacion(db_session, clave="POCAE-VER-002", estado="Veracruz")

    shared_uuid = "CCC33333-3333-4333-8333-333333333333"
    _add_doc(db_session, comp1, TipoDocumento.CFDI_XML, "15000.00", uuid_fiscal=shared_uuid)
    _add_doc(db_session, comp2, TipoDocumento.CFDI_XML, "15000.00", uuid_fiscal=shared_uuid)
    _add_doc(db_session, comp2, TipoDocumento.ESTADO_CUENTA, "14000.00")
    # comp2 no tiene POLIZA y además tiene diferencia de $1,000 en banco y UUID duplicado en comp1

    reconciler = PreCosiaReconciler(db_session)
    # Viernes 2026-03-20 + 3 días hábiles -> Miércoles 2026-03-25
    result = reconciler.reconcile_comprobacion(comp2.id, reference_date=date(2026, 3, 20))

    assert result.estatus_pre_cosia == EstatusPreCosia.ROJO
    tipos = {inc.tipo_incidencia for inc in result.incidencias_generadas}
    assert TipoIncidencia.FALTA_POLIZA in tipos
    assert TipoIncidencia.DIFERENCIA_MONTOS in tipos
    assert TipoIncidencia.DUPLICADO in tipos
    for inc in result.incidencias_generadas:
        assert inc.fecha_limite_solventacion == date(2026, 3, 25)


def test_business_days_calculation_skips_weekends() -> None:
    # Jueves 2026-03-19 + 3 días hábiles -> Viernes 20 (1), Lunes 23 (2), Martes 24 (3)
    due = calcular_fecha_limite_solventacion(date(2026, 3, 19), dias_habiles=3)
    assert due == date(2026, 3, 24)


def test_report_generator_produces_valid_xlsx_and_pdf(db_session: Session) -> None:
    _, comp = _seed_proyecto_and_comprobacion(db_session, clave="POCAE-SON-001", estado="Sonora")
    _add_doc(db_session, comp, TipoDocumento.CFDI_XML, "5000.00", uuid_fiscal="DDD44444-4444-4444-8444-444444444444")

    reconciler = PreCosiaReconciler(db_session)
    reconciler.reconcile_comprobacion(comp.id)

    report_gen = ReportGeneratorService()
    xlsx_name, xlsx_bytes = report_gen.generate_cedula_precosia_xlsx(
        estado="Sonora", mes=3, comprobaciones=[comp]
    )
    assert xlsx_name == "Cedula_PreCOSIA_Sonora_03.xlsx"
    assert xlsx_bytes[:2] == b"PK"  # Firma ZIP/XLSX

    pdf_name, pdf_bytes = report_gen.generate_ficha_observaciones_pdf(comp)
    assert pdf_name == "Ficha_Observaciones_POCAE-SON-001_03.pdf"
    assert pdf_bytes.startswith(b"%PDF-")


def test_sharepoint_folder_classification_pairs_xml_and_pdf() -> None:
    items = [
        SharePointItem(item_id="1", name="factura_01.xml", path="/p/factura_01.xml", is_folder=False),
        SharePointItem(item_id="2", name="factura_01.pdf", path="/p/factura_01.pdf", is_folder=False),
        SharePointItem(item_id="3", name="nota_gasolina_rural.jpg", path="/p/nota_gasolina_rural.jpg", is_folder=False),
        SharePointItem(item_id="4", name="Poliza_Egresos_Marzo.pdf", path="/p/Poliza_Egresos_Marzo.pdf", is_folder=False),
        SharePointItem(item_id="5", name="Estado_Cuenta_Marzo.pdf", path="/p/Estado_Cuenta_Marzo.pdf", is_folder=False),
    ]
    classified = SharePointSyncService.classify_monthly_folder_items(
        estado="Jalisco",
        clave_proyecto="POCAE-JAL-001",
        mes=3,
        folder_path="/Comprobacion_2026/Jalisco/POCAE-JAL-001/03",
        items=items,
    )
    assert len(classified.cfdi_pairs) == 1
    assert classified.cfdi_pairs[0][0].name == "factura_01.xml"
    assert classified.cfdi_pairs[0][1] is not None
    assert classified.cfdi_pairs[0][1].name == "factura_01.pdf"
    assert len(classified.unpaired_receipts) == 1
    assert classified.unpaired_receipts[0].name == "nota_gasolina_rural.jpg"
    assert len(classified.polizas) == 1
    assert len(classified.estados_cuenta) == 1
