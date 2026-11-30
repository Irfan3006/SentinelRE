from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SslCert(Base):
    __tablename__ = "ssl_certs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    sha256_fingerprint: Mapped[str] = mapped_column(String(128), index=True, default="", nullable=False)
    subject: Mapped[str] = mapped_column(Text, default="", nullable=False)
    issuer: Mapped[str] = mapped_column(Text, default="", nullable=False)
    not_before: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    not_after: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    san_list_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    serial_number: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    is_self_signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_expired: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    data_status: Mapped[str] = mapped_column(String(32), default="real_observed", nullable=False)
    error_detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="ssl_certs")


class UrlAnalysis(Base):
    __tablename__ = "url_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    original_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str] = mapped_column(String(16), default="https", nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=443, nullable=False)
    path: Mapped[str] = mapped_column(Text, default="/", nullable=False)
    final_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    redirect_chain_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    headers_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    server_header: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    tls_cert_id: Mapped[int | None] = mapped_column(ForeignKey("ssl_certs.id", ondelete="SET NULL"), nullable=True)
    reputation_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), default="informational", index=True, nullable=False)
    indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    data_status: Mapped[str] = mapped_column(String(32), default="real_observed", nullable=False)
    error_detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="url_analyses")


class DomainIntel(Base):
    __tablename__ = "domain_intel"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    registrar: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    whois_created: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    whois_expires: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    rdap_status: Mapped[str] = mapped_column(String(64), default="unavailable", nullable=False)
    name_servers_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    subdomains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    dns_records_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    whois_raw_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    historical_dns_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    emails_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    data_status: Mapped[str] = mapped_column(String(32), default="real_observed", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="domain_intels")


class IpIntel(Base):
    __tablename__ = "ip_intel"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    ip_version: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    asn: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    asn_org: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    bgp_prefix: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    country_code: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    ptr_record: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    shared_domains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    data_status: Mapped[str] = mapped_column(String(32), default="real_observed", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="ip_intels")


class GraphNode(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (
        UniqueConstraint("investigation_id", "node_key", name="uq_graph_node_inv_key"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    node_key: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    node_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="informational", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="graph_nodes")


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (
        UniqueConstraint("investigation_id", "source_key", "target_key", "relationship_type", name="uq_graph_edge_unique"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False)
    source_key: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    target_key: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="graph_edges")
