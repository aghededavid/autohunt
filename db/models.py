"""SQLAlchemy ORM models."""

import os
from datetime import datetime
from sqlalchemy import (
    Column, Float, ForeignKey, Integer, String, Text, DateTime, create_engine,
    inspect,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class Run(Base):
    __tablename__ = "runs"
    id          = Column(Integer, primary_key=True)
    target      = Column(String(255), nullable=False)
    started_at  = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    status      = Column(String(50), default="running")
    config_snapshot = Column(Text, nullable=True)
    findings    = relationship("Finding", back_populates="run", cascade="all, delete")
    assets      = relationship("Asset", back_populates="run", cascade="all, delete")
    tasks       = relationship("HumanTask", back_populates="run", cascade="all, delete")


class Finding(Base):
    __tablename__ = "findings"
    id          = Column(Integer, primary_key=True)
    run_id      = Column(Integer, ForeignKey("runs.id"), nullable=False)
    title       = Column(String(500), nullable=False)
    severity    = Column(String(20), nullable=False)
    cvss_score  = Column(Float, nullable=True)
    endpoint    = Column(Text, nullable=True)
    parameter   = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    poc         = Column(Text, nullable=True)
    raw_output  = Column(Text, nullable=True)
    evidence    = Column(Text, nullable=True)
    tool_version = Column(String(100), nullable=True)
    verification_level = Column(
        String(30),
        nullable=False,
        default="unverified",
        server_default="unverified",
    )
    status      = Column(String(50), default="new")
    tool        = Column(String(100), nullable=True)
    created_at  = Column(DateTime, default=datetime.utcnow)
    run         = relationship("Run", back_populates="findings")


class Asset(Base):
    __tablename__ = "assets"
    id           = Column(Integer, primary_key=True)
    run_id       = Column(Integer, ForeignKey("runs.id"), nullable=False)
    host         = Column(String(255), nullable=False)
    ip           = Column(String(45), nullable=True)
    status_code  = Column(Integer, nullable=True)
    technologies = Column(Text, nullable=True)
    waf          = Column(String(100), nullable=True)
    asset_type   = Column(String(50), default="subdomain")
    run          = relationship("Run", back_populates="assets")


class RequestLog(Base):
    """Tamper-evident audit trail of every outbound action AutoHunt takes
    against a target (or a third-party service on its behalf, e.g. the
    GitHub API or crt.sh). Written and read exclusively through
    core/audit_log.AuditLog, never through the ORM session — the hash
    chain's correctness depends on serialized read-then-write access
    that a raw sqlite3 connection with BEGIN IMMEDIATE gives directly
    and a pooled ORM session does not. This model exists only so the
    table's schema is created once, in the same place as every other
    table, and so it can be queried read-only elsewhere if needed.

    `granularity` is either:
      - "request": one real HTTP request this process made directly
        (method/url/detail.status_code/detail.response_bytes are exact).
      - "tool_invocation": one external binary (nuclei, sqlmap, dalfox,
        httpx-cli, amass, subfinder, wafw00f, ...) was run; AutoHunt has
        no visibility into that binary's own internal requests, so this
        records the invocation itself (command, target, exit code,
        duration) rather than claiming per-request detail it doesn't have.
    """
    __tablename__ = "request_log"
    id              = Column(Integer, primary_key=True)
    run_id          = Column(Integer, ForeignKey("runs.id"), nullable=False)
    seq             = Column(Integer, nullable=False)
    timestamp       = Column(String(40), nullable=False)
    module          = Column(String(100), nullable=False)
    granularity     = Column(String(20), nullable=False)
    method          = Column(String(10), nullable=True)
    url             = Column(Text, nullable=True)
    detail          = Column(Text, nullable=True)
    prev_hash       = Column(String(64), nullable=False)
    entry_hash      = Column(String(64), nullable=False)
    checkpoint_root = Column(String(64), nullable=True)


class HumanTask(Base):
    __tablename__ = "human_tasks"
    id          = Column(Integer, primary_key=True)
    run_id      = Column(Integer, ForeignKey("runs.id"), nullable=False)
    title       = Column(String(500), nullable=False)
    category    = Column(String(100), nullable=True)
    severity    = Column(String(20), nullable=True)
    steps       = Column(Text, nullable=True)
    target_url  = Column(Text, nullable=True)
    status      = Column(String(50), default="pending")
    run         = relationship("Run", back_populates="tasks")


def get_engine(db_path: str = None):
    db_path = db_path or os.getenv("DB_PATH", "autohunt.db")
    engine = create_engine(f"sqlite:///{db_path}", echo=False)
    Base.metadata.create_all(engine)
    _migrate_provenance_columns(engine)
    return engine


def _migrate_provenance_columns(engine) -> None:
    additions = {
        "runs": {
            "config_snapshot": "TEXT",
        },
        "findings": {
            "evidence": "TEXT",
            "tool_version": "VARCHAR(100)",
            "verification_level": (
                "VARCHAR(30) NOT NULL DEFAULT 'unverified'"
            ),
        },
    }
    with engine.begin() as connection:
        for table, columns in additions.items():
            existing = {
                column["name"] for column in inspect(connection).get_columns(table)
            }
            for name, definition in columns.items():
                if name not in existing:
                    connection.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {name} {definition}"
                    )
