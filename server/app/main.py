from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from . import __version__
from .api import admin, agent_api, assets, auth, fleet, msrc_api, tenants
from .config import settings
from .db import engine
from .services import msrc

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if settings.msrc_sync_enabled:
        msrc.start_scheduler()  # Microsoft security data for the exact-build check
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="VulnMgr",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if settings.dev_mode else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.dev_mode else None,
        # No OpenTelemetry collector is deployed, and exported exception logs would carry
        # stack traces and request data off the box. Off until explicitly wanted.
        telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False,
                   "exclude": lambda scope: True},
    )

    @app.middleware("http")
    async def security_layer(request: Request, call_next):
        path = request.url.path
        # CSRF: the session cookie is SameSite=Strict, and every state-changing panel call
        # must also carry a custom header, which a cross-site form or image cannot send.
        if path.startswith("/api/") and request.method not in SAFE_METHODS and request.headers.get("x-vm-csrf") != "1":
            return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
        response = await call_next(request)
        if path.startswith("/agent/"):
            response.headers["X-VM-Server-Time"] = str(int(time.time()))
        elif not path.startswith("/api/docs") and path != "/api/openapi.json":
            response.headers["Content-Security-Policy"] = CSP
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=()"
        response.headers["X-Content-Type-Options"] = "nosniff"
        if path.startswith(("/api/", "/agent/")):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    for r in (agent_api.router, auth.router, tenants.router, assets.router, fleet.router, admin.router, msrc_api.router):
        app.include_router(r)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"ok": True, "version": __version__}

    _mount_spa(app)
    return app


def _mount_spa(app: FastAPI) -> None:
    dist = Path(settings.web_dist_dir).resolve()
    if not (dist / "index.html").is_file():
        logging.getLogger("vulnmgr").warning("Web panel not built (%s missing); serving API only", dist / "index.html")
        return
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith(("api/", "agent/")):
            raise HTTPException(404)
        candidate = (dist / full_path).resolve()
        if full_path and candidate.is_file() and dist in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-cache"})


app = create_app()
