# Build context is the repository root:  docker compose -f deploy/docker-compose.yml build
# Stage 1: build the React panel (glibc base: Vite 8 / TypeScript 7 ship native binaries).
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY web/ ./
RUN npm run build

# Stage 2: API server + static panel.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    VM_WEB_DIST_DIR=/app/web \
    VM_DATA_DIR=/data \
    VM_AGENT_BUILDS_DIR=/agent_builds
WORKDIR /app
RUN useradd --system --uid 10001 --no-create-home --home-dir /app vulnmgr \
 && mkdir -p /data && chown vulnmgr /data
COPY server/requirements.txt ./
RUN pip install -r requirements.txt
COPY server/app ./app
COPY server/migrations ./migrations
COPY server/alembic.ini ./
COPY --from=web /web/dist ./web
USER vulnmgr
EXPOSE 8000
# One worker on purpose: the agent nonce cache and rate limiters are in-process.
# FastAPI's thread pool handles concurrency; 1000+ agents is well within one process.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1 --proxy-headers --forwarded-allow-ips='*' --no-server-header"]
