from __future__ import annotations

import threading

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..audit import audit
from ..db import get_db
from ..deps import CurrentUser, client_ip, get_current_user, require_platform_admin
from ..services import msrc

router = APIRouter(prefix="/api/v1/msrc", tags=["msrc"])


@router.get("/status")
def msrc_status(cu: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    return msrc.status(db)


@router.post("/sync", status_code=202)
def msrc_sync(request: Request, cu: CurrentUser = Depends(require_platform_admin), db: Session = Depends(get_db)):
    audit(db, "msrc.sync_requested", user=cu.user, ip=client_ip(request))
    db.commit()
    threading.Thread(target=msrc.sync, name="msrc-sync-manual", daemon=True).start()
    return {"ok": True, "message": "Sync started. It can take a few minutes the first time."}
