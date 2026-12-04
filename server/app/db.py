"""Database engine, sessions, and tenant isolation.

Tenant isolation has two layers:
1. Every tenant-owned query filters on tenant_id in application code.
2. On PostgreSQL, Row-Level Security policies (see migrations) only return rows of
   the tenant set in `app.tenant_id` for the current transaction. A forgotten WHERE
   clause therefore returns nothing instead of another company's data.
"""
from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from .config import settings


def utcnow() -> datetime:
    """Naive UTC timestamp (stored as UTC everywhere, on SQLite and PostgreSQL alike)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _make_engine():
    url = settings.database_url
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        db_path = url.split("///", 1)[-1]
        if db_path and db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    eng = create_engine(url, **kwargs)
    if eng.dialect.name == "sqlite":

        @event.listens_for(eng, "connect")
        def _sqlite_pragmas(dbapi_conn, _):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

    return eng


engine = _make_engine()
IS_POSTGRES = engine.dialect.name == "postgresql"
SessionLocal = sessionmaker(engine, expire_on_commit=False, autoflush=True)


@event.listens_for(SessionLocal, "after_begin")
def _apply_tenant_context(session: Session, _transaction, connection) -> None:
    # set_config(..., true) is transaction-local, so it must be re-applied on every new transaction.
    if connection.dialect.name != "postgresql":
        return
    tid = session.info.get("tenant_id")
    connection.execute(
        text("SELECT set_config('app.tenant_id', :t, true), set_config('app.bypass_rls', :b, true)"),
        {"t": str(tid) if tid else "", "b": "on" if session.info.get("bypass_rls") else "off"},
    )


def _push_context(db: Session) -> None:
    if IS_POSTGRES and db.in_transaction():
        db.execute(
            text("SELECT set_config('app.tenant_id', :t, true), set_config('app.bypass_rls', :b, true)"),
            {
                "t": str(db.info.get("tenant_id") or ""),
                "b": "on" if db.info.get("bypass_rls") else "off",
            },
        )


def set_tenant(db: Session, tenant_id: uuid.UUID | None) -> None:
    """Scope this session to one company (and turn off any bypass)."""
    db.info["tenant_id"] = tenant_id
    db.info["bypass_rls"] = False
    _push_context(db)


def set_bypass(db: Session) -> None:
    """Cross-tenant access for platform-level operations (login, enrollment key lookup,
    platform admin overviews). Every use must still filter explicitly."""
    db.info["tenant_id"] = None
    db.info["bypass_rls"] = True
    _push_context(db)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
