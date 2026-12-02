"""Esquema relacional SQLAlchemy 2.0 para PostgreSQL 16 (Pre-COSIA POCAE 2026).

Incluye las 4 entidades contables centrales:
1. `proyectos`
2. `comprobaciones_mes`
3. `comprobantes_detalle`
4. `incidencias_gasto`

Las 3 entidades de Seguridad Institucional, Administración RBAC y Configuración:
5. `usuarios`
6. `configuracion_sistema`
7. `bitacora_auditoria`

Y la entidad del Catálogo Oficial del SAT (`c_ClaveProdServ`) y Elegibilidad POCAE:
8. `catalogo_sat_prod_serv`

Los campos sensibles (`cuenta_bancaria`, `rfc_emisor`, valores secretos de API)
se almacenan cifrados mediante AES-256-GCM en columnas `LargeBinary` (`BYTEA` en
PostgreSQL) junto con su respectivo índice ciego (`_bindex`) HMAC-SHA256.
"""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
import enum
from typing import Any
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.security.encryption import (
    decrypt_sensitive_field,
    encrypt_sensitive_field,
    generate_blind_index,
)

# Tipo JSON adaptable: usa JSONB nativo en PostgreSQL y JSON estándar en SQLite (tests)
JSONBType = JSON().with_variant(JSONB(), "postgresql")


class EstatusPreCosia(str, enum.Enum):
    """Semáforo de dictamen Pre-COSIA."""

    VERDE = "VERDE"
    AMARILLO = "AMARILLO"
    ROJO = "ROJO"


class TipoDocumento(str, enum.Enum):
    """Clasificación documental dentro del expediente mensual de SharePoint."""

    CFDI_XML = "CFDI_XML"
    RECIBO_OCR = "RECIBO_OCR"
    POLIZA = "POLIZA"
    ESTADO_CUENTA = "ESTADO_CUENTA"


class RubroGasto(str, enum.Enum):
    """Rubros normados por los lineamientos operativos del POCAE."""

    PERSONAL = "PERSONAL"
    MATERIALES = "MATERIALES"
    SERVICIOS = "SERVICIOS"


class TipoIncidencia(str, enum.Enum):
    """Tipología de observaciones e inconsistencias Pre-COSIA."""

    DIFERENCIA_MONTOS = "DIFERENCIA_MONTOS"
    FALTA_POLIZA = "FALTA_POLIZA"
    SIN_SALIDA_BANCO = "SIN_SALIDA_BANCO"
    DUPLICADO = "DUPLICADO"
    CONCEPTO_NO_ELEGIBLE = "CONCEPTO_NO_ELEGIBLE"


class EstatusIncidencia(str, enum.Enum):
    """Estado de atención de la incidencia."""

    ABIERTA = "ABIERTA"
    SOLVENTADA = "SOLVENTADA"


class RolUsuario(str, enum.Enum):
    """Roles institucionales RBAC del sistema Pre-COSIA."""

    ADMIN_SISTEMA = "ADMIN_SISTEMA"
    DICTAMINADOR_CENTRAL = "DICTAMINADOR_CENTRAL"
    AUDITOR_ESTATAL = "AUDITOR_ESTATAL"


class NivelAutorizacionDependencia(str, enum.Enum):
    """Nivel de autorización en la Lista Blanca de la Dependencia (Eslabón 3 Pre-COSIA)."""

    AUTORIZADO = "AUTORIZADO"  # Semáforo VERDE
    REVISION_TECNICA = "REVISION_TECNICA"  # Semáforo AMARILLO (requiere justificación técnica)
    NO_AUTORIZADO = "NO_AUTORIZADO"  # Semáforo ROJO (CONCEPTO_NO_ELEGIBLE)


class NivelRiesgoPLD(str, enum.Enum):
    """Clasificación de Grado de Riesgo PLD/EBR (LFPIORPI / Lineamientos UIF)."""

    BAJO = "BAJO"  # 0 - 29 pts -> Semáforo VERDE (Debida Diligencia Simplificada)
    MEDIO = "MEDIO"  # 30 - 69 pts -> Semáforo AMARILLO (Debida Diligencia Reforzada: 32-D y Beneficiario Controlador)
    ALTO_CRITICO = "ALTO_CRITICO"  # 70 - 100 pts -> Semáforo ROJO (Bloqueo Preventivo PLD / Operación Inusual)



class Proyecto(Base):
    """Entidad 1: Catálogo de Proyectos Estatales autorizados en POCAE 2026."""

    __tablename__ = "proyectos"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    clave_proyecto: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True, unique=True
    )
    nombre: Mapped[str] = mapped_column(Text, nullable=False)
    estado: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    instancia_ejecutora: Mapped[str] = mapped_column(String(150), nullable=False)
    cuenta_bancaria: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    cuenta_bancaria_bindex: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    presupuesto_autorizado: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )

    comprobaciones: Mapped[list[ComprobacionMes]] = relationship(
        "ComprobacionMes",
        back_populates="proyecto",
        cascade="all, delete-orphan",
    )

    def set_cuenta_bancaria(self, clabe_or_account: str) -> None:
        """Cifra la cuenta bancaria con AES-256-GCM y calcula su Blind Index HMAC-SHA256."""
        self.cuenta_bancaria = encrypt_sensitive_field(clabe_or_account)
        self.cuenta_bancaria_bindex = generate_blind_index(clabe_or_account)

    def get_cuenta_bancaria(self) -> str:
        """Descifra en memoria la cuenta bancaria del proyecto."""
        return decrypt_sensitive_field(self.cuenta_bancaria)


class ComprobacionMes(Base):
    """Entidad 2: Cierre y conciliación mensual de gasto por proyecto."""

    __tablename__ = "comprobaciones_mes"
    __table_args__ = (
        CheckConstraint("mes >= 1 AND mes <= 12", name="ck_comprobaciones_mes_rango"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    proyecto_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("proyectos.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    ejercicio: Mapped[int] = mapped_column(Integer, nullable=False, default=2026)
    mes: Mapped[int] = mapped_column(Integer, nullable=False)
    estatus_pre_cosia: Mapped[EstatusPreCosia] = mapped_column(
        Enum(EstatusPreCosia, name="estatus_pre_cosia_enum"),
        nullable=False,
        default=EstatusPreCosia.ROJO,
    )
    total_comprobado: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    total_polizas: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    total_banco: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    diferencia_calculada: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    sharepoint_folder_path: Mapped[str] = mapped_column(Text, nullable=False)
    ultima_sincronizacion: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=False), nullable=True
    )

    proyecto: Mapped[Proyecto] = relationship("Proyecto", back_populates="comprobaciones")
    comprobantes: Mapped[list[ComprobanteDetalle]] = relationship(
        "ComprobanteDetalle",
        back_populates="comprobacion",
        cascade="all, delete-orphan",
    )
    incidencias: Mapped[list[IncidenciaGasto]] = relationship(
        "IncidenciaGasto",
        back_populates="comprobacion",
        cascade="all, delete-orphan",
    )


class ComprobanteDetalle(Base):
    """Entidad 3: Desglose unitario de CFDI 4.0 XML, Recibos OCR, Pólizas y Estados de Cuenta."""

    __tablename__ = "comprobantes_detalle"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    comprobacion_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("comprobaciones_mes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tipo_documento: Mapped[TipoDocumento] = mapped_column(
        Enum(TipoDocumento, name="tipo_documento_enum"), nullable=False
    )
    uuid_fiscal: Mapped[str | None] = mapped_column(
        String(36), nullable=True, index=True
    )
    rfc_emisor: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    rfc_emisor_bindex: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    fecha_emision: Mapped[date] = mapped_column(Date, nullable=False)
    subtotal: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    iva: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    retenciones: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    total: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )
    rubro_gasto: Mapped[RubroGasto] = mapped_column(
        Enum(RubroGasto, name="rubro_gasto_enum"), nullable=False
    )
    pdf_asociado_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    datos_crudos_json: Mapped[dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=dict
    )

    comprobacion: Mapped[ComprobacionMes] = relationship(
        "ComprobacionMes", back_populates="comprobantes"
    )
    incidencias: Mapped[list[IncidenciaGasto]] = relationship(
        "IncidenciaGasto", back_populates="comprobante"
    )

    def set_rfc_emisor(self, rfc: str) -> None:
        """Cifra el RFC del emisor con AES-256-GCM y genera su Blind Index HMAC-SHA256."""
        self.rfc_emisor = encrypt_sensitive_field(rfc)
        self.rfc_emisor_bindex = generate_blind_index(rfc)

    def get_rfc_emisor(self) -> str:
        """Descifra el RFC del emisor."""
        return decrypt_sensitive_field(self.rfc_emisor)


class IncidenciaGasto(Base):
    """Entidad 4: Observaciones e inconsistencias detectadas durante el dictamen Pre-COSIA."""

    __tablename__ = "incidencias_gasto"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    comprobacion_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("comprobaciones_mes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    comprobante_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("comprobantes_detalle.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    tipo_incidencia: Mapped[TipoIncidencia] = mapped_column(
        Enum(TipoIncidencia, name="tipo_incidencia_enum"), nullable=False
    )
    descripcion: Mapped[str] = mapped_column(Text, nullable=False)
    fecha_limite_solventacion: Mapped[date] = mapped_column(Date, nullable=False)
    estatus: Mapped[EstatusIncidencia] = mapped_column(
        Enum(EstatusIncidencia, name="estatus_incidencia_enum"),
        nullable=False,
        default=EstatusIncidencia.ABIERTA,
    )

    comprobacion: Mapped[ComprobacionMes] = relationship(
        "ComprobacionMes", back_populates="incidencias"
    )
    comprobante: Mapped[ComprobanteDetalle | None] = relationship(
        "ComprobanteDetalle", back_populates="incidencias"
    )


class Usuario(Base):
    """Entidad 5: Usuarios institucionales y control de acceso basado en roles (RBAC)."""

    __tablename__ = "usuarios"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    username: Mapped[str] = mapped_column(
        String(60), nullable=False, unique=True, index=True
    )
    email: Mapped[str] = mapped_column(
        String(150), nullable=False, unique=True, index=True
    )
    nombre_completo: Mapped[str] = mapped_column(String(150), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    rol: Mapped[RolUsuario] = mapped_column(
        Enum(RolUsuario, name="rol_usuario_enum"),
        nullable=False,
        default=RolUsuario.AUDITOR_ESTATAL,
    )
    estado_asignado: Mapped[str | None] = mapped_column(
        String(50), nullable=True, index=True
    )
    activo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    ultimo_acceso: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=False), nullable=True
    )
    creado_en: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow
    )


class ConfiguracionSistema(Base):
    """Entidad 6: Parámetros de conectores y llaves de API cifradas con AES-256-GCM."""

    __tablename__ = "configuracion_sistema"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    clave: Mapped[str] = mapped_column(
        String(100), nullable=False, unique=True, index=True
    )
    categoria: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    descripcion: Mapped[str] = mapped_column(Text, nullable=False)
    es_secreto: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    valor_texto: Mapped[str | None] = mapped_column(Text, nullable=True)
    valor_cifrado: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    actualizado_en: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow
    )
    actualizado_por: Mapped[str | None] = mapped_column(String(100), nullable=True)

    def set_valor(self, raw_value: str, es_secreto: bool | None = None) -> None:
        """Almacena el valor en claro o cifrado en AES-256-GCM si es un secreto de API."""
        if es_secreto is not None:
            self.es_secreto = es_secreto
        if self.es_secreto:
            self.valor_cifrado = encrypt_sensitive_field(raw_value)
            self.valor_texto = None
        else:
            self.valor_texto = raw_value.strip()
            self.valor_cifrado = None
        self.actualizado_en = datetime.utcnow()

    def get_valor(self) -> str:
        """Obtiene el valor real (descifrando en memoria si es secreto)."""
        if self.es_secreto and self.valor_cifrado:
            return decrypt_sensitive_field(self.valor_cifrado)
        return self.valor_texto or ""

    def get_valor_enmascarado(self) -> str:
        """Devuelve una representación enmascarada segura para mostrar en la vista."""
        if not self.es_secreto:
            return self.valor_texto or ""
        if not self.valor_cifrado:
            return "No configurado"
        try:
            plain = decrypt_sensitive_field(self.valor_cifrado)
            if len(plain) <= 4:
                return "••••••••••••"
            return f"••••••••••••••••{plain[-4:]}"
        except Exception:
            return "•••••••••••• (Cifrado)"


class BitacoraAuditoria(Base):
    """Entidad 7: Bitácora inmutable de acciones críticas de usuarios y configuración."""

    __tablename__ = "bitacora_auditoria"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    usuario_username: Mapped[str] = mapped_column(
        String(60), nullable=False, index=True
    )
    rol_usuario: Mapped[str] = mapped_column(String(40), nullable=False)
    accion: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    modulo: Mapped[str] = mapped_column(String(80), nullable=False)
    detalle: Mapped[str] = mapped_column(Text, nullable=False)
    ip_origen: Mapped[str | None] = mapped_column(String(60), nullable=True)
    fecha_evento: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow, index=True
    )


class CatalogoSATProdServ(Base):
    """Entidad 8: Catálogo Oficial del SAT (`c_ClaveProdServ`) y Matriz de Lista Blanca de la Dependencia."""

    __tablename__ = "catalogo_sat_prod_serv"

    clave_prod_serv: Mapped[str] = mapped_column(
        String(16), primary_key=True, nullable=False
    )
    descripcion: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    incluye_iva_trasladado: Mapped[str | None] = mapped_column(
        String(30), nullable=True
    )
    incluye_ieps_trasladado: Mapped[str | None] = mapped_column(
        String(30), nullable=True
    )
    palabras_similares: Mapped[str | None] = mapped_column(Text, nullable=True)
    rubro_pocae: Mapped[RubroGasto] = mapped_column(
        Enum(RubroGasto, name="rubro_gasto_enum"),
        nullable=False,
        default=RubroGasto.SERVICIOS,
        index=True,
    )
    es_elegible_pocae: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    nivel_autorizacion_dependencia: Mapped[NivelAutorizacionDependencia] = mapped_column(
        Enum(NivelAutorizacionDependencia, name="nivel_autorizacion_dep_enum"),
        nullable=False,
        default=NivelAutorizacionDependencia.AUTORIZADO,
        index=True,
    )
    en_lista_blanca_dependencia: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    partida_presupuestal_cog: Mapped[str | None] = mapped_column(
        String(30), nullable=True
    )
    lineamiento_normativo: Mapped[str | None] = mapped_column(Text, nullable=True)
    vigente_sat: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    fuente_archivo: Mapped[str | None] = mapped_column(String(150), nullable=True)
    actualizado_en: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow
    )


class ListaNegraSAT(Base):
    """Entidad 9: Padrón local de contribuyentes sancionados SAT (Artículo 69 y 69-B CFF).

    Permite cruces masivos en sub-milisegundos con costo $0.00 mediante `rfc_bindex`
    (HMAC-SHA256) y `rfc` normalizado, alimentado desde los CSV de Datos Abiertos del SAT
    (`Listado_Completo_69-B.csv`, `No localizados.csv`, `Firmes.csv`, `Exigibles.csv`).
    """

    __tablename__ = "lista_negra_sat_69_69b"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    rfc: Mapped[str] = mapped_column(
        String(20), nullable=False, unique=True, index=True
    )
    rfc_bindex: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    razon_social: Mapped[str] = mapped_column(Text, nullable=False)
    articulo_cff: Mapped[str] = mapped_column(
        String(20), nullable=False, index=True
    )  # "69-B" | "69"
    supuesto_situacion: Mapped[str] = mapped_column(
        String(80), nullable=False, index=True
    )  # "Definitivo", "Presunto", "No Localizado", "Crédito Firme", "Sentencia Condenatoria", "Desvirtuado"
    oficio_sat_dof: Mapped[str | None] = mapped_column(Text, nullable=True)
    fecha_publicacion: Mapped[str | None] = mapped_column(String(40), nullable=True)
    bloquea_conciliacion: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    fuente_archivo: Mapped[str | None] = mapped_column(String(150), nullable=True)
    actualizado_en: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow
    )


class ExpedientePLDSujeto(Base):
    """Entidad 10: Expediente Digital de Investigación KYB/KYC y Score PLD/EBR (0-100 pts).

    Cumple con la obligación de 'investigar' clientes/proveedores bajo el Enfoque Basado en Riesgo
    (LFPIORPI, UIF y Art. 32-B Ter CFF de Beneficiario Controlador).
    """

    __tablename__ = "expedientes_pld_sujetos"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    rfc_cifrado: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    rfc_bindex: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    razon_social: Mapped[str] = mapped_column(Text, nullable=False)
    tipo_persona: Mapped[str] = mapped_column(
        String(20), nullable=False, default="MORAL"
    )  # "MORAL" | "FISICA"
    fecha_constitucion_rfc: Mapped[date | None] = mapped_column(Date, nullable=True)
    antiguedad_meses: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    regimen_fiscal: Mapped[str | None] = mapped_column(String(20), nullable=True)
    cp_domicilio_fiscal: Mapped[str | None] = mapped_column(String(10), nullable=True)

    score_pld: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, index=True
    )
    nivel_riesgo_pld: Mapped[NivelRiesgoPLD] = mapped_column(
        Enum(NivelRiesgoPLD, name="nivel_riesgo_pld_enum"),
        nullable=False,
        default=NivelRiesgoPLD.BAJO,
        index=True,
    )
    numero_operaciones_acumuladas: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1
    )
    monto_acumulado_operaciones: Mapped[Decimal] = mapped_column(
        Numeric(14, 2), nullable=False, default=Decimal("0.00")
    )

    alerta_empresa_reciente: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    alerta_fraccionamiento: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    alerta_folios_consecutivos: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    alerta_inconsistencia_giro: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    alerta_lista_negra_pld: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )

    # Controles de Debida Diligencia Reforzada (Solventación humana por Oficial de Cumplimiento)
    opinion_32d_positiva: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    beneficiario_controlador_identificado: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    dictamen_oficial_cumplimiento: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    factores_riesgo_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType, nullable=False, default=list
    )
    ultima_evaluacion: Mapped[datetime] = mapped_column(
        DateTime(timezone=False), nullable=False, default=datetime.utcnow
    )

    def set_rfc(self, rfc: str) -> None:
        """Cifra el RFC del sujeto investigado con AES-256-GCM y calcula su Blind Index HMAC-SHA256."""
        clean = rfc.strip().upper()
        self.rfc_cifrado = encrypt_sensitive_field(clean)
        self.rfc_bindex = generate_blind_index(clean)

    def get_rfc(self) -> str:
        """Descifra en memoria el RFC del sujeto investigado."""
        return decrypt_sensitive_field(self.rfc_cifrado)

