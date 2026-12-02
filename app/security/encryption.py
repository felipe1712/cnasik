"""Cifrado en reposo AES-256-GCM e indexación ciega HMAC-SHA256 (Blind Index).

Cumple con los lineamientos de privacidad institucional para proteger RFC de
personas físicas, CURP y números de cuentas bancarias antes de almacenarlos en
PostgreSQL, permitiendo búsquedas exactas indexadas mediante HMAC-SHA256.
"""

import hashlib
import hmac
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

NONCE_SIZE_BYTES = 12  # Estándar NIST SP 800-38D para AES-GCM (96 bits)


class FieldEncryptor:
    """Motor criptográfico determinista para Blind Index y probabilístico para AES-256-GCM."""

    def __init__(
        self,
        aes_key_hex: str | None = None,
        hmac_key_hex: str | None = None,
    ) -> None:
        settings = get_settings()
        raw_aes_hex = aes_key_hex or settings.AES_MASTER_KEY_HEX
        raw_hmac_hex = hmac_key_hex or settings.HMAC_BLIND_INDEX_KEY_HEX

        self._aes_key = bytes.fromhex(raw_aes_hex)
        self._hmac_key = bytes.fromhex(raw_hmac_hex)

        if len(self._aes_key) != 32:
            raise ValueError("La llave maestra AES debe ser exactamente de 32 bytes (256 bits).")
        if len(self._hmac_key) < 32:
            raise ValueError("La llave HMAC para Blind Index debe tener al menos 32 bytes.")

        self._aesgcm = AESGCM(self._aes_key)

    @staticmethod
    def _normalize(value: str) -> str:
        """Normaliza texto sensible (trim y mayúsculas) para consistencia en Blind Index."""
        if not isinstance(value, str):
            raise TypeError("El valor a cifrar o indexar debe ser una cadena de texto.")
        return value.strip().upper()

    def encrypt(self, plaintext: str, associated_data: bytes | None = None) -> bytes:
        """Cifra un campo sensible con AES-256-GCM.

        Formato de salida en BYTEA: `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
        """
        normalized = self._normalize(plaintext)
        nonce = os.urandom(NONCE_SIZE_BYTES)
        ciphertext = self._aesgcm.encrypt(nonce, normalized.encode("utf-8"), associated_data)
        return nonce + ciphertext

    def decrypt(self, encrypted_blob: bytes, associated_data: bytes | None = None) -> str:
        """Descifra un bloque BYTEA generado por `encrypt` y verifica autenticidad GCM."""
        if not encrypted_blob or len(encrypted_blob) <= NONCE_SIZE_BYTES + 16:
            raise ValueError("El bloque cifrado es inválido o está truncado.")
        nonce = encrypted_blob[:NONCE_SIZE_BYTES]
        ciphertext = encrypted_blob[NONCE_SIZE_BYTES:]
        plaintext_bytes = self._aesgcm.decrypt(nonce, ciphertext, associated_data)
        return plaintext_bytes.decode("utf-8")

    def compute_blind_index(self, plaintext: str) -> str:
        """Genera un hash HMAC-SHA256 hexadecimal (64 caracteres) como Blind Index."""
        normalized = self._normalize(plaintext)
        digest = hmac.new(
            self._hmac_key,
            normalized.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return digest


# Helpers directos de conveniencia
def encrypt_sensitive_field(plaintext: str, associated_data: bytes | None = None) -> bytes:
    """Cifra un campo sensible con la configuración activa."""
    return FieldEncryptor().encrypt(plaintext, associated_data=associated_data)


def decrypt_sensitive_field(encrypted_blob: bytes, associated_data: bytes | None = None) -> str:
    """Descifra un campo sensible con la configuración activa."""
    return FieldEncryptor().decrypt(encrypted_blob, associated_data=associated_data)


def generate_blind_index(plaintext: str) -> str:
    """Calcula el Blind Index HMAC-SHA256 de 64 caracteres para búsquedas SQL."""
    return FieldEncryptor().compute_blind_index(plaintext)
