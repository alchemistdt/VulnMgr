from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from .models import AuditLog


def audit(
    db: Session,
    action: str,
    *,
    tenant_id: uuid.UUID | None = None,
    user=None,
    actor: str = "user",
    actor_name: str = "",
    target_type: str = "",
    target_id: Any = "",
    details: dict | None = None,
    ip: str = "",
) -> None:
    """Append an audit record in the caller's transaction (committed with the change it describes)."""
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=getattr(user, "id", None),
            actor=actor,
            actor_name=actor_name or getattr(user, "email", ""),
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id else "",
            details=details or {},
            ip=ip,
        )
    )
