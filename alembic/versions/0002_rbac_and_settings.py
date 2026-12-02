"""Migración 0002: Tablas de Seguridad Institucional (Usuarios RBAC, Configuración API Cifrada y Bitácora).

Revision ID: 0002_rbac_and_settings
Revises: 0001_initial_precosia
Create Date: 2026-01-16 10:00:00
"""

from collections.abc import Sequence
from alembic import op
import sqlalchemy as sa

revision: str = "0002_rbac_and_settings"
down_revision: str | None = "0001_initial_precosia"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    rol_usuario_enum = sa.Enum(
        "ADMIN_SISTEMA",
        "DICTAMINADOR_CENTRAL",
        "AUDITOR_ESTATAL",
        name="rol_usuario_enum",
    )

    op.create_table(
        "usuarios",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("username", sa.String(length=60), nullable=False),
        sa.Column("email", sa.String(length=150), nullable=False),
        sa.Column("nombre_completo", sa.String(length=150), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("rol", rol_usuario_enum, nullable=False),
        sa.Column("estado_asignado", sa.String(length=50), nullable=True),
        sa.Column("activo", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("ultimo_acceso", sa.DateTime(timezone=False), nullable=True),
        sa.Column("creado_en", sa.DateTime(timezone=False), nullable=False),
    )
    op.create_index("ix_usuarios_username", "usuarios", ["username"], unique=True)
    op.create_index("ix_usuarios_email", "usuarios", ["email"], unique=True)
    op.create_index(
        "ix_usuarios_estado_asignado", "usuarios", ["estado_asignado"], unique=False
    )

    op.create_table(
        "configuracion_sistema",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("clave", sa.String(length=100), nullable=False),
        sa.Column("categoria", sa.String(length=60), nullable=False),
        sa.Column("descripcion", sa.Text(), nullable=False),
        sa.Column("es_secreto", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("valor_texto", sa.Text(), nullable=True),
        sa.Column("valor_cifrado", sa.LargeBinary(), nullable=True),
        sa.Column("actualizado_en", sa.DateTime(timezone=False), nullable=False),
        sa.Column("actualizado_por", sa.String(length=100), nullable=True),
    )
    op.create_index(
        "ix_configuracion_sistema_clave", "configuracion_sistema", ["clave"], unique=True
    )
    op.create_index(
        "ix_configuracion_sistema_categoria",
        "configuracion_sistema",
        ["categoria"],
        unique=False,
    )

    op.create_table(
        "bitacora_auditoria",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("usuario_username", sa.String(length=60), nullable=False),
        sa.Column("rol_usuario", sa.String(length=40), nullable=False),
        sa.Column("accion", sa.String(length=120), nullable=False),
        sa.Column("modulo", sa.String(length=80), nullable=False),
        sa.Column("detalle", sa.Text(), nullable=False),
        sa.Column("ip_origen", sa.String(length=60), nullable=True),
        sa.Column("fecha_evento", sa.DateTime(timezone=False), nullable=False),
    )
    op.create_index(
        "ix_bitacora_auditoria_usuario_username",
        "bitacora_auditoria",
        ["usuario_username"],
        unique=False,
    )
    op.create_index(
        "ix_bitacora_auditoria_accion", "bitacora_auditoria", ["accion"], unique=False
    )
    op.create_index(
        "ix_bitacora_auditoria_fecha_evento",
        "bitacora_auditoria",
        ["fecha_evento"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("bitacora_auditoria")
    op.drop_table("configuracion_sistema")
    op.drop_table("usuarios")
