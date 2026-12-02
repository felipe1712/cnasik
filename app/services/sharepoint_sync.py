"""Conector y Worker de Sincronización con Microsoft SharePoint (`services/sharepoint_sync.py`).

Principios operativos:
- 100% desacoplado de SISIA: lee y escribe exclusivamente en Microsoft SharePoint
  vía Microsoft Graph API (`msal` + `httpx`) y en PostgreSQL local.
- Escanea la estructura jerárquica: `/Comprobacion_2026/{Estado}/{Proyecto}/{Mes}/`.
- Identifica pares `.xml` + `.pdf`, notas de remisión/viáticos sin XML, pólizas
  contables escaneadas y estados de cuenta mensuales.
- Implementa reintentos con *exponential backoff* y respeto al header `Retry-After`
  ante respuestas HTTP 429 (Throttling) o 503 de Microsoft Graph API.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from pathlib import Path
import time
from typing import Any, Callable

import httpx
import msal

from app.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class SharePointItem:
    """Representa un archivo o carpeta dentro de la biblioteca de SharePoint."""

    item_id: str
    name: str
    path: str
    is_folder: bool
    size: int = 0
    download_url: str | None = None


@dataclass
class MonthlyFolderClassification:
    """Clasificación documental de una carpeta `/Comprobacion_2026/{Estado}/{Proyecto}/{Mes}/`."""

    estado: str
    clave_proyecto: str
    mes: int
    folder_path: str
    cfdi_pairs: list[tuple[SharePointItem, SharePointItem | None]] = field(
        default_factory=list
    )
    unpaired_receipts: list[SharePointItem] = field(default_factory=list)
    polizas: list[SharePointItem] = field(default_factory=list)
    estados_cuenta: list[SharePointItem] = field(default_factory=list)


class SharePointThrottlingError(RuntimeError):
    """Excepción lanzada tras agotar los reintentos con backoff exponencial ante Graph API."""


class SharePointSyncService:
    """Cliente Microsoft Graph API con backoff exponencial y clasificador de expedientes."""

    GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"

    def __init__(
        self,
        max_retries: int = 4,
        base_backoff_seconds: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = get_settings()
        self.max_retries = max_retries
        self.base_backoff_seconds = base_backoff_seconds
        self._sleep = sleep_fn
        self._access_token: str | None = None

    def acquire_token(self) -> str:
        """Obtiene token OAuth2 Client Credentials mediante MSAL."""
        if self.settings.AZURE_CLIENT_SECRET == "mock-secret":
            self._access_token = "mock-graph-access-token"
            return self._access_token

        authority = f"https://login.microsoftonline.com/{self.settings.AZURE_TENANT_ID}"
        app = msal.ConfidentialClientApplication(
            client_id=self.settings.AZURE_CLIENT_ID,
            client_credential=self.settings.AZURE_CLIENT_SECRET,
            authority=authority,
        )
        result = app.acquire_token_for_client(
            scopes=["https://graph.microsoft.com/.default"]
        )
        if "access_token" not in result:
            raise RuntimeError(
                f"Error de autenticación MSAL con Microsoft Graph: {result.get('error_description')}"
            )
        self._access_token = str(result["access_token"])
        return self._access_token

    def request_with_backoff(
        self,
        method: str,
        url: str,
        http_client: httpx.Client | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Ejecuta una petición HTTP hacia Graph API con Exponential Backoff ante 429/502/503/504."""
        token = self._access_token or self.acquire_token()
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {token}"

        client = http_client or httpx.Client(timeout=30.0)
        close_client = http_client is None

        try:
            for attempt in range(self.max_retries + 1):
                response = client.request(method, url, headers=headers, **kwargs)
                if response.status_code not in (429, 502, 503, 504):
                    response.raise_for_status()
                    return response

                if attempt == self.max_retries:
                    raise SharePointThrottlingError(
                        f"Microsoft Graph API límite de reintentos excedido ({self.max_retries}) "
                        f"con código HTTP {response.status_code} en {url}"
                    )

                retry_after = response.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    wait_seconds = float(retry_after)
                else:
                    wait_seconds = self.base_backoff_seconds * (2**attempt)

                logger.warning(
                    "Throttling/Error transitorio HTTP %s en Microsoft Graph (intento %d/%d). "
                    "Reintentando en %.2f segundos...",
                    response.status_code,
                    attempt + 1,
                    self.max_retries,
                    wait_seconds,
                )
                self._sleep(wait_seconds)
        finally:
            if close_client:
                client.close()

        raise SharePointThrottlingError("Fallo inesperado en bucle de reintentos Graph API.")

    @staticmethod
    def classify_monthly_folder_items(
        estado: str,
        clave_proyecto: str,
        mes: int,
        folder_path: str,
        items: list[SharePointItem],
    ) -> MonthlyFolderClassification:
        """Empareja archivos `.xml` + `.pdf` y separa pólizas, estados de cuenta y notas OCR."""
        classification = MonthlyFolderClassification(
            estado=estado,
            clave_proyecto=clave_proyecto,
            mes=mes,
            folder_path=folder_path,
        )

        xml_by_stem: dict[str, SharePointItem] = {}
        pdf_or_img_by_stem: dict[str, SharePointItem] = {}

        for item in items:
            if item.is_folder:
                continue

            lower_name = item.name.lower()
            stem = Path(item.name).stem.lower()

            if "poliza" in lower_name or "póliza" in lower_name or "transferencia" in lower_name:
                classification.polizas.append(item)
            elif (
                "estado_cuenta" in lower_name
                or "estadodecuenta" in lower_name
                or "edo_cta" in lower_name
                or "banco" in lower_name
            ):
                classification.estados_cuenta.append(item)
            elif lower_name.endswith(".xml"):
                xml_by_stem[stem] = item
            elif lower_name.endswith((".pdf", ".jpg", ".jpeg", ".png")):
                pdf_or_img_by_stem[stem] = item

        paired_stems: set[str] = set()
        for stem, xml_item in xml_by_stem.items():
            matching_pdf = pdf_or_img_by_stem.get(stem)
            if matching_pdf is not None:
                paired_stems.add(stem)
            classification.cfdi_pairs.append((xml_item, matching_pdf))

        for stem, doc_item in pdf_or_img_by_stem.items():
            if stem not in paired_stems:
                classification.unpaired_receipts.append(doc_item)

        return classification

    def upload_file_to_sharepoint(
        self,
        target_folder_path: str,
        filename: str,
        file_bytes: bytes,
        http_client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        """Sube la Cédula Pre-COSIA (.xlsx) o Ficha de Observaciones (.pdf) a SharePoint."""
        clean_folder = target_folder_path.strip("/")
        remote_path = f"/{clean_folder}/{filename}"

        if self.settings.AZURE_CLIENT_SECRET == "mock-secret":
            logger.info(
                "Modo local/simulado: archivo %s (%d bytes) preparado para ruta SharePoint %s",
                filename,
                len(file_bytes),
                remote_path,
            )
            return {
                "status": "uploaded_simulated",
                "remote_path": remote_path,
                "size_bytes": len(file_bytes),
            }

        url = (
            f"{self.GRAPH_BASE_URL}/sites/{self.settings.SHAREPOINT_SITE_ID}"
            f"/drives/{self.settings.SHAREPOINT_DRIVE_ID}/root:{remote_path}:/content"
        )
        response = self.request_with_backoff(
            "PUT",
            url,
            http_client=http_client,
            content=file_bytes,
            headers={"Content-Type": "application/octet-stream"},
        )
        return response.json()
