"""Generador de Cédulas Pre-COSIA en Excel y Fichas de Observaciones en PDF (`services/report_generator.py`).

Genera:
1. `Cedula_PreCOSIA_{Estado}_{Mes}.xlsx`: Libro formal de Excel con los proyectos del
   estado dictaminados en semáforo (VERDE / AMARILLO / ROJO), totales comprobados,
   pólizas, banco y diferencias.
2. `Ficha_Observaciones_{Proyecto}_{Mes}.pdf`: Documento formal en PDF con las
   inconsistencias detectadas y la fecha límite de 3 días hábiles para solventar.
"""

from __future__ import annotations

from datetime import date
from io import BytesIO
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.schema import ComprobacionMes, EstatusPreCosia


class ReportGeneratorService:
    """Servicio generador de entregables oficiales Pre-COSIA (XLSX y PDF)."""

    STATUS_FILLS = {
        EstatusPreCosia.VERDE.value: PatternFill(
            start_color="C6EFCE", end_color="C6EFCE", fill_type="solid"
        ),
        EstatusPreCosia.AMARILLO.value: PatternFill(
            start_color="FFEB9C", end_color="FFEB9C", fill_type="solid"
        ),
        EstatusPreCosia.ROJO.value: PatternFill(
            start_color="FFC7CE", end_color="FFC7CE", fill_type="solid"
        ),
    }

    def generate_cedula_precosia_xlsx(
        self,
        estado: str,
        mes: int,
        comprobaciones: list[ComprobacionMes],
        output_dir: Path | None = None,
    ) -> tuple[str, bytes]:
        """Genera el archivo `Cedula_PreCOSIA_{Estado}_{Mes}.xlsx` y retorna `(filename, bytes)`."""
        safe_estado = estado.strip().replace(" ", "_")
        filename = f"Cedula_PreCOSIA_{safe_estado}_{mes:02d}.xlsx"

        wb = Workbook()
        ws = wb.active
        ws.title = f"PreCOSIA_{mes:02d}_2026"

        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill(
            start_color="1F4E78", end_color="1F4E78", fill_type="solid"
        )

        headers = [
            "Clave Proyecto",
            "Nombre del Proyecto",
            "Estado",
            "Instancia Ejecutora",
            "Ejercicio",
            "Mes",
            "Total Comprobado ($)",
            "Total Pólizas ($)",
            "Total Banco ($)",
            "Diferencia ($)",
            "Semáforo Pre-COSIA",
            "Incidencias Abiertas",
        ]
        ws.append(headers)

        for col_idx in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")

        for comp in comprobaciones:
            proy = comp.proyecto
            estatus_str = (
                comp.estatus_pre_cosia.value
                if isinstance(comp.estatus_pre_cosia, EstatusPreCosia)
                else str(comp.estatus_pre_cosia)
            )
            abiertas_count = sum(1 for i in comp.incidencias if i.estatus.value == "ABIERTA")

            row_data = [
                proy.clave_proyecto if proy else "N/A",
                proy.nombre if proy else "N/A",
                proy.estado if proy else estado,
                proy.instancia_ejecutora if proy else "N/A",
                comp.ejercicio,
                comp.mes,
                float(comp.total_comprobado),
                float(comp.total_polizas),
                float(comp.total_banco),
                float(comp.diferencia_calculada),
                estatus_str,
                abiertas_count,
            ]
            ws.append(row_data)

            current_row = ws.max_row
            status_cell = ws.cell(row=current_row, column=11)
            if estatus_str in self.STATUS_FILLS:
                status_cell.fill = self.STATUS_FILLS[estatus_str]
                status_cell.font = Font(bold=True)

        buffer = BytesIO()
        wb.save(buffer)
        xlsx_bytes = buffer.getvalue()

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / filename).write_bytes(xlsx_bytes)

        return filename, xlsx_bytes

    def generate_ficha_observaciones_pdf(
        self,
        comprobacion: ComprobacionMes,
        output_dir: Path | None = None,
    ) -> tuple[str, bytes]:
        """Genera `Ficha_Observaciones_{Proyecto}_{Mes}.pdf` con plazo de 3 días hábiles."""
        proy = comprobacion.proyecto
        clave = proy.clave_proyecto if proy else "PROYECTO"
        safe_clave = clave.strip().replace(" ", "_")
        filename = f"Ficha_Observaciones_{safe_clave}_{comprobacion.mes:02d}.pdf"

        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            leftMargin=40,
            rightMargin=40,
            topMargin=40,
            bottomMargin=40,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "FichaTitle",
            parent=styles["Heading1"],
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#1F4E78"),
            spaceAfter=12,
        )
        body_style = styles["BodyText"]

        elements = []
        elements.append(
            Paragraph(
                "DICTAMEN PRE-COSIA (POCAE 2026) - FICHA TÉCNICA DE OBSERVACIONES",
                title_style,
            )
        )
        elements.append(
            Paragraph(
                f"<b>Proyecto:</b> {clave} - {proy.nombre if proy else ''}<br/>"
                f"<b>Estado / Instancia Ejecutora:</b> {proy.estado if proy else ''} / "
                f"{proy.instancia_ejecutora if proy else ''}<br/>"
                f"<b>Periodo Comprobado:</b> Mes {comprobacion.mes:02d} / Ejercicio {comprobacion.ejercicio}<br/>"
                f"<b>Estatus Semáforo Pre-COSIA:</b> {comprobacion.estatus_pre_cosia.value}<br/>"
                f"<b>Fecha de Emisión:</b> {date.today().isoformat()}",
                body_style,
            )
        )
        elements.append(Spacer(1, 14))

        resumen_data = [
            ["Concepto Conciliado", "Importe ($ MXN)"],
            ["Total Comprobantes (CFDI 4.0 + Recibos)", f"${comprobacion.total_comprobado:,.2f}"],
            ["Total Pólizas Contables / Transferencias", f"${comprobacion.total_polizas:,.2f}"],
            ["Total Cargos en Estado de Cuenta Bancario", f"${comprobacion.total_banco:,.2f}"],
            ["Diferencia Calculada", f"${comprobacion.diferencia_calculada:,.2f}"],
        ]
        resumen_table = Table(resumen_data, colWidths=[300, 180])
        resumen_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E78")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (1, 1), (1, -1), "RIGHT"),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        elements.append(resumen_table)
        elements.append(Spacer(1, 18))

        elements.append(
            Paragraph(
                "<b>Detalle de Inconsistencias y Plazo Normativo de Solventación (3 Días Hábiles):</b>",
                styles["Heading3"],
            )
        )

        inc_rows = [["Tipo de Incidencia", "Descripción Detallada", "Fecha Límite (Día +3)", "Estatus"]]
        if comprobacion.incidencias:
            for inc in comprobacion.incidencias:
                inc_rows.append(
                    [
                        inc.tipo_incidencia.value,
                        Paragraph(inc.descripcion, body_style),
                        inc.fecha_limite_solventacion.isoformat(),
                        inc.estatus.value,
                    ]
                )
        else:
            inc_rows.append(
                [
                    "SIN OBSERVACIONES",
                    Paragraph(
                        "Expediente mensual conciliado sin diferencias aritméticas ni documentales.",
                        body_style,
                    ),
                    "N/A",
                    "SOLVENTADA",
                ]
            )

        inc_table = Table(inc_rows, colWidths=[115, 225, 85, 75])
        inc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#8B0000")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(inc_table)
        elements.append(Spacer(1, 14))
        elements.append(
            Paragraph(
                "<i>Nota Normativa: La Instancia Ejecutora cuenta con un plazo improrrogable de "
                "3 días hábiles contados a partir de la notificación de la presente ficha para "
                "cargar las aclaraciones o documentos faltantes en el repositorio oficial de SharePoint.</i>",
                body_style,
            )
        )

        doc.build(elements)
        pdf_bytes = buffer.getvalue()

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / filename).write_bytes(pdf_bytes)

        return filename, pdf_bytes
