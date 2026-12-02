"""Migración inicial Pre-COSIA POCAE 2026: extensión pgvector y 4 entidades principales.

Revision ID: 0001_initial_precosia
Revises: None
Create Date: 2026-01-15 09:00:00
"""

from collections.abc import Sequence
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_precosia"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    estatus_pre_cosia_enum = sa.Enum(
        "VERDE", "AMARILLO", "ROJO", name="estatus_pre_cosia_enum"
    )
    tipo_documento_enum = sa.Enum(
        "CFDI_XML", "RECIBO_OCR", "POLIZA", "ESTADO_CUENTA", name="tipo_documento_enum"
    )
    rubro_gasto_enum = sa.Enum(
        "PERSONAL", "MATERIALES", "SERVICIOS", name="rubro_gasto_enum"
    )
    tipo_incidencia_enum = sa.Enum(
        "DIFERENCIA_MONTOS",
        "FALTA_POLIZA",
        "SIN_SALIDA_BANCO",
        "DUPLICADO",
        "CONCEPTO_NO_ELEGIBLE",
        name="tipo_incidencia_enum",
    )
    estatus_incidencia_enum = sa.Enum(
        "ABIERTA", "SOLVENTADA", name="estatus_incidencia_enum"
    )

    op.create_table(
        "proyectos",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("clave_proyecto", sa.String(length=100), nullable=False),
        sa.Column("nombre", sa.Text(), nullable=False),
        sa.Column("estado", sa.String(length=50), nullable=False),
        sa.Column("instancia_ejecutora", sa.String(length=150), nullable=False),
        sa.Column("cuenta_bancaria", sa.LargeBinary(), nullable=False),
        sa.Column("cuenta_bancaria_bindex", sa.String(length=64), nullable=False),
        sa.Column("presupuesto_autorizado", sa.Numeric(precision=14, scale=2), nullable=False),
    )
    op.create_index("ix_proyectos_clave_proyecto", "proyectos", ["clave_proyecto"], unique=True)
    op.create_index("ix_proyectos_estado", "proyectos", ["estado"], unique=False)
    op.create_index(
        "ix_proyectos_cuenta_bancaria_bindex", "proyectos", ["cuenta_bancaria_bindex"], unique=False
    )

    op.create_table(
        "comprobaciones_mes",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "proyecto_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("proyectos.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ejercicio", sa.Integer(), nullable=False, server_default="2026"),
        sa.Column("mes", sa.Integer(), nullable=False),
        sa.Column("estatus_pre_cosia", estatus_pre_cosia_enum, nullable=False),
        sa.Column("total_comprobado", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("total_polizas", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("total_banco", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("diferencia_calculada", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("sharepoint_folder_path", sa.Text(), nullable=False),
        sa.Column("ultima_sincronizacion", sa.DateTime(timezone=False), nullable=True),
        sa.CheckConstraint("mes >= 1 AND mes <= 12", name="ck_comprobaciones_mes_rango"),
    )
    op.create_index(
        "ix_comprobaciones_mes_proyecto_id", "comprobaciones_mes", ["proyecto_id"], unique=False
    )

    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

    op.create_table(
        "comprobantes_detalle",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "comprobacion_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("comprobaciones_mes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tipo_documento", tipo_documento_enum, nullable=False),
        sa.Column("uuid_fiscal", sa.String(length=36), nullable=True),
        sa.Column("rfc_emisor", sa.LargeBinary(), nullable=False),
        sa.Column("rfc_emisor_bindex", sa.String(length=64), nullable=False),
        sa.Column("fecha_emision", sa.Date(), nullable=False),
        sa.Column("subtotal", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("iva", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("retenciones", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("total", sa.Numeric(precision=14, scale=2), nullable=False),
        sa.Column("rubro_gasto", rubro_gasto_enum, nullable=False),
        sa.Column("pdf_asociado_path", sa.Text(), nullable=True),
        sa.Column("datos_crudos_json", json_type, nullable=False),
    )
    op.create_index(
        "ix_comprobantes_detalle_comprobacion_id",
        "comprobantes_detalle",
        ["comprobacion_id"],
        unique=False,
    )
    op.create_index(
        "ix_comprobantes_detalle_uuid_fiscal",
        "comprobantes_detalle",
        ["uuid_fiscal"],
        unique=False,
    )
    op.create_index(
        "ix_comprobantes_detalle_rfc_emisor_bindex",
        "comprobantes_detalle",
        ["rfc_emisor_bindex"],
        unique=False,
    )

    op.create_table(
        "incidencias_gasto",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "comprobacion_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("comprobaciones_mes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "comprobante_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("comprobantes_detalle.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("tipo_incidencia", tipo_incidencia_enum, nullable=False),
        sa.Column("descripcion", sa.Text(), nullable=False),
        sa.Column("fecha_limite_solventacion", sa.Date(), nullable=False),
        sa.Column("estatus", estatus_incidencia_enum, nullable=False),
    )
    op.create_index(
        "ix_incidencias_gasto_comprobacion_id",
        "incidencias_gasto",
        ["comprobacion_id"],
        unique=False,
    )
    op.create_index(
        "ix_incidencias_gasto_comprobante_id",
        "incidencias_gasto",
        ["comprobante_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("incidencias_gasto")
    op.drop_table("comprobantes_detalle")
    op.drop_table("comprobaciones_mes")
    op.drop_table("proyectos")
