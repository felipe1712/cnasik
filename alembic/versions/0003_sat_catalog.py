"""Migración 0003: Tablas del Catálogo Oficial SAT + Lista Blanca Dependencia y Padrón 69/69-B.

Revision ID: 0003_sat_catalog
Revises: 0002_rbac_and_settings
Create Date: 2026-01-16 12:00:00
"""

from collections.abc import Sequence
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_sat_catalog"
down_revision: str | None = "0002_rbac_and_settings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    rubro_gasto_enum = sa.Enum(
        "PERSONAL", "MATERIALES", "SERVICIOS", name="rubro_gasto_enum"
    ).with_variant(
        postgresql.ENUM(
            "PERSONAL",
            "MATERIALES",
            "SERVICIOS",
            name="rubro_gasto_enum",
            create_type=False,
        ),
        "postgresql",
    )
    nivel_autorizacion_dep_enum = sa.Enum(
        "AUTORIZADO",
        "REVISION_TECNICA",
        "NO_AUTORIZADO",
        name="nivel_autorizacion_dep_enum",
    )

    op.create_table(
        "catalogo_sat_prod_serv",
        sa.Column("clave_prod_serv", sa.String(length=16), primary_key=True, nullable=False),
        sa.Column("descripcion", sa.Text(), nullable=False),
        sa.Column("incluye_iva_trasladado", sa.String(length=30), nullable=True),
        sa.Column("incluye_ieps_trasladado", sa.String(length=30), nullable=True),
        sa.Column("palabras_similares", sa.Text(), nullable=True),
        sa.Column("rubro_pocae", rubro_gasto_enum, nullable=False),
        sa.Column("es_elegible_pocae", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "nivel_autorizacion_dependencia",
            nivel_autorizacion_dep_enum,
            nullable=False,
            server_default="AUTORIZADO",
        ),
        sa.Column(
            "en_lista_blanca_dependencia", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column("partida_presupuestal_cog", sa.String(length=60), nullable=True),
        sa.Column("lineamiento_normativo", sa.Text(), nullable=True),
        sa.Column("vigente_sat", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("fuente_archivo", sa.String(length=150), nullable=True),
        sa.Column("actualizado_en", sa.DateTime(timezone=False), nullable=False),
    )
    op.create_index(
        "ix_catalogo_sat_prod_serv_descripcion",
        "catalogo_sat_prod_serv",
        ["descripcion"],
        unique=False,
    )
    op.create_index(
        "ix_catalogo_sat_prod_serv_rubro_pocae",
        "catalogo_sat_prod_serv",
        ["rubro_pocae"],
        unique=False,
    )
    op.create_index(
        "ix_catalogo_sat_prod_serv_es_elegible_pocae",
        "catalogo_sat_prod_serv",
        ["es_elegible_pocae"],
        unique=False,
    )
    op.create_index(
        "ix_catalogo_sat_prod_serv_nivel_aut_dep",
        "catalogo_sat_prod_serv",
        ["nivel_autorizacion_dependencia"],
        unique=False,
    )
    op.create_index(
        "ix_catalogo_sat_prod_serv_en_lista_blanca",
        "catalogo_sat_prod_serv",
        ["en_lista_blanca_dependencia"],
        unique=False,
    )

    op.create_table(
        "lista_negra_sat_69_69b",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("rfc", sa.String(length=20), nullable=False),
        sa.Column("rfc_bindex", sa.String(length=64), nullable=False),
        sa.Column("razon_social", sa.Text(), nullable=False),
        sa.Column("articulo_cff", sa.String(length=20), nullable=False),
        sa.Column("supuesto_situacion", sa.String(length=80), nullable=False),
        sa.Column("oficio_sat_dof", sa.Text(), nullable=True),
        sa.Column("fecha_publicacion", sa.String(length=40), nullable=True),
        sa.Column("bloquea_conciliacion", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("fuente_archivo", sa.String(length=150), nullable=True),
        sa.Column("actualizado_en", sa.DateTime(timezone=False), nullable=False),
    )
    op.create_index("ix_lista_negra_sat_rfc", "lista_negra_sat_69_69b", ["rfc"], unique=True)
    op.create_index(
        "ix_lista_negra_sat_rfc_bindex", "lista_negra_sat_69_69b", ["rfc_bindex"], unique=True
    )
    op.create_index(
        "ix_lista_negra_sat_articulo_cff", "lista_negra_sat_69_69b", ["articulo_cff"], unique=False
    )
    op.create_index(
        "ix_lista_negra_sat_supuesto",
        "lista_negra_sat_69_69b",
        ["supuesto_situacion"],
        unique=False,
    )
    op.create_index(
        "ix_lista_negra_sat_bloquea",
        "lista_negra_sat_69_69b",
        ["bloquea_conciliacion"],
        unique=False,
    )

    nivel_riesgo_pld_enum = sa.Enum(
        "BAJO",
        "MEDIO",
        "ALTO_CRITICO",
        name="nivel_riesgo_pld_enum",
    )

    op.create_table(
        "expedientes_pld_sujetos",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("rfc_cifrado", sa.LargeBinary(), nullable=False),
        sa.Column("rfc_bindex", sa.String(length=64), nullable=False),
        sa.Column("razon_social", sa.Text(), nullable=False),
        sa.Column("tipo_persona", sa.String(length=20), nullable=False, server_default="MORAL"),
        sa.Column("fecha_constitucion_rfc", sa.Date(), nullable=True),
        sa.Column("antiguedad_meses", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("regimen_fiscal", sa.String(length=20), nullable=True),
        sa.Column("cp_domicilio_fiscal", sa.String(length=10), nullable=True),
        sa.Column("score_pld", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "nivel_riesgo_pld",
            nivel_riesgo_pld_enum,
            nullable=False,
            server_default="BAJO",
        ),
        sa.Column("numero_operaciones_acumuladas", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "monto_acumulado_operaciones",
            sa.Numeric(precision=14, scale=2),
            nullable=False,
            server_default="0.00",
        ),
        sa.Column("alerta_empresa_reciente", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("alerta_fraccionamiento", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("alerta_folios_consecutivos", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("alerta_inconsistencia_giro", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("alerta_lista_negra_pld", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("opinion_32d_positiva", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "beneficiario_controlador_identificado",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("dictamen_oficial_cumplimiento", sa.Text(), nullable=True),
        sa.Column(
            "factores_riesgo_json",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("ultima_evaluacion", sa.DateTime(timezone=False), nullable=False),
    )
    op.create_index(
        "ix_expedientes_pld_rfc_bindex",
        "expedientes_pld_sujetos",
        ["rfc_bindex"],
        unique=True,
    )
    op.create_index(
        "ix_expedientes_pld_score",
        "expedientes_pld_sujetos",
        ["score_pld"],
        unique=False,
    )
    op.create_index(
        "ix_expedientes_pld_nivel",
        "expedientes_pld_sujetos",
        ["nivel_riesgo_pld"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("expedientes_pld_sujetos")
    op.drop_table("lista_negra_sat_69_69b")
    op.drop_table("catalogo_sat_prod_serv")
