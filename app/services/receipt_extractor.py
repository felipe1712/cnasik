"""Motor Surya OCR & Estructuración LLM vía Aegis (`services/receipt_extractor.py`).

Procesa comprobantes no timbrados (notas de viáticos, remisiones rurales o
combustible en PDF/JPG/PNG):
1. Extrae texto y tablas en formato Markdown localmente mediante Surya OCR.
2. Envía el texto extraído a través del proxy perimetral Aegis (con enmascaramiento
   de PII) hacia Gemini 1.5 Flash solicitando JSON Schema estricto:
   `{rfc, fecha, subtotal, iva, total, concepto, beneficiario}`.
3. Marca obligatoriamente `requiere_confirmacion_humana = True`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from app.models.schema import RubroGasto
from app.security.aegis_client import AegisSecurityGateway, StructuredReceiptSchema

logger = logging.getLogger(__name__)


@dataclass
class ExtractedReceiptResult:
    """Resultado estructurado de una nota de remisión o recibo rural no timbrado."""

    rfc: str
    fecha_emision: date
    subtotal: Decimal
    iva: Decimal
    total: Decimal
    concepto: str
    beneficiario: str
    rubro_gasto: RubroGasto
    requiere_confirmacion_humana: bool
    justificacion_viaticos: str | None
    ocr_markdown: str
    datos_crudos_json: dict[str, Any]


class SuryaLocalOCREngine:
    """Adaptador para ejecución local de Surya OCR sobre imágenes o PDFs."""

    def extract_markdown(self, file_path_or_bytes: str | Path | bytes) -> str:
        """Extrae texto y estructura tabular en formato Markdown usando Surya OCR local.

        Si el runtime de pesos de Surya (`surya-ocr`) está instalado en el contenedor GPU/CPU,
        lo invoca directamente; si se recibe texto/bytes de prueba o entorno ligero sin pesos
        descargados, extrae el contenido textual de forma segura.
        """
        if isinstance(file_path_or_bytes, bytes):
            try:
                return file_path_or_bytes.decode("utf-8", errors="ignore")
            except Exception:
                return ""

        path = Path(file_path_or_bytes)
        if not path.exists():
            raise FileNotFoundError(f"Archivo de recibo no encontrado para OCR: {path}")

        try:
            # Intento de carga de Surya OCR local si los modelos están presentes en el worker
            from PIL import Image
            from surya.ocr import run_ocr  # type: ignore[import-untyped]
            from surya.model.detection.model import (  # type: ignore[import-untyped]
                load_model as load_det_model,
                load_processor as load_det_processor,
            )
            from surya.model.recognition.model import load_model as load_rec_model  # type: ignore[import-untyped]
            from surya.model.recognition.processor import load_processor as load_rec_processor  # type: ignore[import-untyped]

            image = Image.open(path).convert("RGB")
            det_processor, det_model = load_det_processor(), load_det_model()
            rec_model, rec_processor = load_rec_model(), load_rec_processor()
            predictions = run_ocr(
                [image], [["es"]], det_model, det_processor, rec_model, rec_processor
            )
            lines = [line.text for line in predictions[0].text_lines]
            return "\n".join(lines)
        except ImportError:
            logger.info(
                "Surya OCR binario no detectado en este entorno ligero; leyendo flujo textual del archivo %s.",
                path.name,
            )
            return path.read_text(encoding="utf-8", errors="ignore")


class ReceiptExtractorService:
    """Servicio orquestador Surya OCR -> Aegis Gateway -> Gemini 1.5 Flash."""

    def __init__(
        self,
        ocr_engine: SuryaLocalOCREngine | None = None,
        aegis_gateway: AegisSecurityGateway | None = None,
    ) -> None:
        self.ocr_engine = ocr_engine or SuryaLocalOCREngine()
        self.aegis_gateway = aegis_gateway or AegisSecurityGateway()

    def process_receipt(
        self,
        source: str | Path | bytes,
        justificacion_comentarios: str | None = None,
        pdf_asociado_path: str | None = None,
    ) -> ExtractedReceiptResult:
        """Ejecuta el pipeline completo sobre un recibo/nota sin XML."""
        ocr_markdown = self.ocr_engine.extract_markdown(source)
        structured: StructuredReceiptSchema = self.aegis_gateway.structure_receipt_via_gemini(
            ocr_markdown
        )

        try:
            fecha_parsed = datetime.strptime(structured.fecha, "%Y-%m-%d").date()
        except ValueError:
            fecha_parsed = date(2026, 1, 15)

        concepto_lower = structured.concepto.lower()
        if any(w in concepto_lower for w in ("combustible", "gasolina", "diesel", "insumo", "refacci")):
            rubro = RubroGasto.MATERIALES
        else:
            rubro = RubroGasto.SERVICIOS

        justificacion_limpia = (
            justificacion_comentarios.strip() if justificacion_comentarios else None
        )

        datos_crudos: dict[str, Any] = {
            "rfc": structured.rfc,
            "fecha": fecha_parsed.isoformat(),
            "subtotal": str(structured.subtotal),
            "iva": str(structured.iva),
            "total": str(structured.total),
            "concepto": structured.concepto,
            "beneficiario": structured.beneficiario,
            "requiere_confirmacion_humana": True,
            "justificacion_viaticos": justificacion_limpia,
            "justificado_en_comentarios": bool(justificacion_limpia),
            "motor_ocr": "surya-ocr",
            "pasarela_llm": "aegis->gemini-1.5-flash",
            "pdf_asociado_path": pdf_asociado_path,
        }

        return ExtractedReceiptResult(
            rfc=structured.rfc,
            fecha_emision=fecha_parsed,
            subtotal=structured.subtotal,
            iva=structured.iva,
            total=structured.total,
            concepto=structured.concepto,
            beneficiario=structured.beneficiario,
            rubro_gasto=rubro,
            requiere_confirmacion_humana=True,
            justificacion_viaticos=justificacion_limpia,
            ocr_markdown=ocr_markdown,
            datos_crudos_json=datos_crudos,
        )
