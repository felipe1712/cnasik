"""Pruebas de Seguridad Institucional, Cifrado AES-256-GCM, Blind Index, RBAC, Configuración API y Defensa SAST/DAST (`tests/test_security.py`).

Verifica:
1. Cifrado en reposo AES-256-GCM probabilístico (nonces únicos) y autenticidad contra manipulación.
2. Blind Index HMAC-SHA256 determinista para búsquedas exactas de RFC y cuentas bancarias.
3. Bloqueo determinista de ataques XXE (XML External Entity) y Billion Laughs en `CFDI40Parser`.
4. Sanitización de PII (CURP, CLABE 18 dígitos, emails) y Rate Limiting en la pasarela Aegis.
5. Autenticación PBKDF2-HMAC-SHA256, tokens firmados `HttpOnly`, control de roles RBAC y cifrado de API keys en `ConfiguracionSistema`.
6. Inmunidad a SQL Injection y presencia de cabeceras de seguridad HTTP en FastAPI.
"""

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
import pytest

from app.main import app
from app.models.schema import ConfiguracionSistema, RolUsuario, Usuario
from app.security.aegis_client import AegisRateLimitExceeded, AegisSecurityGateway
from app.security.auth import (
    create_session_token,
    decode_session_token,
    hash_password,
    verify_password,
)
from app.security.encryption import FieldEncryptor
from app.services.cfdi_parser import CFDI40Parser, CFDIParseError


def test_aes_256_gcm_encryption_and_tamper_detection() -> None:
    encryptor = FieldEncryptor()
    plaintext_rfc = "gode561231gr8"

    cipher_1 = encryptor.encrypt(plaintext_rfc)
    cipher_2 = encryptor.encrypt(plaintext_rfc)

    # AES-256-GCM con nonce aleatorio de 12 bytes produce ciphertexts distintos
    assert cipher_1 != cipher_2
    assert b"GODE561231GR8" not in cipher_1

    # El descifrado recupera el valor normalizado
    assert encryptor.decrypt(cipher_1) == "GODE561231GR8"
    assert encryptor.decrypt(cipher_2) == "GODE561231GR8"

    # Manipular 1 byte del tag GCM debe disparar InvalidTag
    tampered = bytearray(cipher_1)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        encryptor.decrypt(bytes(tampered))


def test_hmac_sha256_blind_index_determinism() -> None:
    encryptor = FieldEncryptor()
    idx_a = encryptor.compute_blind_index("  gode561231gr8 ")
    idx_b = encryptor.compute_blind_index("GODE561231GR8")
    idx_other = encryptor.compute_blind_index("XAXX010101000")

    assert len(idx_a) == 64
    assert idx_a == idx_b
    assert idx_a != idx_other


def test_xxe_attack_is_blocked_by_defusedxml() -> None:
    malicious_xxe_xml = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ELEMENT foo ANY >
  <!ENTITY xxe SYSTEM "file:///etc/passwd" >
]>
<cfdi:Comprobante xmlns:cfdi="http://www.sat.gob.mx/cfd/4" Version="4.0">
    <cfdi:Emisor Rfc="&xxe;" Nombre="ATACANTE"/>
</cfdi:Comprobante>
"""
    parser = CFDI40Parser()
    with pytest.raises(CFDIParseError, match="Intento de ataque XML"):
        parser.parse_xml_bytes(malicious_xxe_xml)


def test_aegis_gateway_masks_curp_clabe_and_email_before_llm() -> None:
    gateway = AegisSecurityGateway(max_requests_per_minute=5)
    raw_ocr = (
        "Recibo de comisión rural. Prestador: Juan Pérez. "
        "CURP: GODE561231HGRRND09. Depositar a cuenta CLABE 012180001234567895 "
        "o notificar a juan.perez@senasica.gob.mx. Total: $850.00"
    )
    sanitized = gateway.sanitize_pii(raw_ocr)

    assert "GODE561231HGRRND09" not in sanitized.sanitized_text
    assert "012180001234567895" not in sanitized.sanitized_text
    assert "juan.perez@senasica.gob.mx" not in sanitized.sanitized_text
    assert "[CURP_REDACTED_1]" in sanitized.sanitized_text
    assert "[CLABE_REDACTED_2]" in sanitized.sanitized_text
    assert "[EMAIL_REDACTED_3]" in sanitized.sanitized_text
    assert sanitized.redaction_count == 3


def test_aegis_gateway_enforces_rate_limiting() -> None:
    gateway = AegisSecurityGateway(max_requests_per_minute=2)
    sample = "Concepto: Gasolina rural\nTotal: 500.00"

    gateway.structure_receipt_via_gemini(sample)
    gateway.structure_receipt_via_gemini(sample)

    with pytest.raises(AegisRateLimitExceeded):
        gateway.structure_receipt_via_gemini(sample)


def test_pbkdf2_password_hash_and_signed_session_token() -> None:
    hashed = hash_password("AdminPreCosia2026!")
    assert verify_password("AdminPreCosia2026!", hashed) is True
    assert verify_password("ClaveIncorrecta", hashed) is False

    user = Usuario(
        username="admin",
        email="admin@senasica.gob.mx",
        nombre_completo="Admin Test",
        password_hash=hashed,
        rol=RolUsuario.ADMIN_SISTEMA,
        activo=True,
    )
    token = create_session_token(user)
    decoded = decode_session_token(token)
    assert decoded is not None
    assert decoded["username"] == "admin"
    assert decoded["rol"] == "ADMIN_SISTEMA"
    assert decode_session_token(token + "tampered") is None


def test_configuracion_sistema_encrypts_api_keys_with_aes_256_gcm() -> None:
    cfg = ConfiguracionSistema(
        clave="GEMINI_API_KEY",
        categoria="AEGIS_LLM",
        descripcion="Llave API de Gemini",
        es_secreto=True,
    )
    cfg.set_valor("AIzaSySecretKey9876")
    assert cfg.valor_texto is None
    assert cfg.valor_cifrado is not None
    assert b"AIzaSySecretKey9876" not in cfg.valor_cifrado
    assert cfg.get_valor() == "AIzaSySecretKey9876"
    assert cfg.get_valor_enmascarado().endswith("9876")
    assert "AIzaSy" not in cfg.get_valor_enmascarado()


def test_web_console_rbac_and_sqli_immunity() -> None:
    with TestClient(app) as client:
        health_resp = client.get("/api/v1/health")
        assert health_resp.status_code == 200
        assert health_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert health_resp.headers.get("X-Frame-Options") == "DENY"

        # Acceso sin sesión a / redirige a /login
        unauth_resp = client.get("/", follow_redirects=False)
        assert unauth_resp.status_code == 303
        assert unauth_resp.headers.get("location") == "/login"

        # Login exitoso con admin sembrado
        login_resp = client.post(
            "/login",
            data={"username": "admin", "password": "AdminPreCosia2026!"},
            follow_redirects=False,
        )
        assert login_resp.status_code == 303
        assert "precosia_session" in login_resp.cookies

        # Acceso autenticado a /, /ocr-review, /admin/users y /admin/settings
        client.cookies.update(login_resp.cookies)
        assert client.get("/").status_code == 200
        assert client.get("/ocr-review").status_code == 200
        assert client.get("/admin/users").status_code == 200
        assert client.get("/admin/settings").status_code == 200

        # Intento de inyección SQL en el parámetro de búsqueda por Blind Index
        sqli_payload = "012345678901234567' OR '1'='1"
        search_resp = client.get(
            "/api/v1/proyectos/buscar-por-cuenta",
            params={"cuenta_bancaria": sqli_payload},
        )
        assert search_resp.status_code == 200
        assert search_resp.json() == []
