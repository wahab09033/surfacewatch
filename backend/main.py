"""SurfaceWatch API.

Run with:  uvicorn main:app --reload
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import redis.exceptions
from fastapi import FastAPI, Query, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text

from config import settings
from core.deps import authenticate_websocket
from core.errors import ErrorHandlingMiddleware, internal_error_response
from core.events import async_redis, close_async_redis, read_history, scan_channel
from core.metrics import MetricsMiddleware, render_metrics_response
from core.request_context import RequestIdMiddleware
from core.security_headers import SecurityHeadersMiddleware
from db.database import AsyncSessionLocal, async_engine
from models import Scan
from routes import (
    alerts,
    assets,
    audit,
    auth,
    domains,
    findings,
    integrations,
    reports,
    scans,
    schedules,
    sso,
)

logging.basicConfig(
    level=settings.log_level,
    # request_id on every line. The record factory in core.request_context puts
    # the attribute on every LogRecord — including lines written outside a
    # request, where it renders as "-" — so this format string is safe
    # unconditionally. It is the first field after the timestamp because the
    # usual way to read these logs is `grep <id>` from a bug report.
    format="%(asctime)s %(levelname)-8s [%(request_id)s] %(name)s: %(message)s",
)
logger = logging.getLogger("surfacewatch")

# WebSocket close codes (RFC 6455 private range).
WS_UNAUTHORIZED = 4401
WS_FORBIDDEN = 4403
WS_NOT_FOUND = 4404


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    logger.info("SurfaceWatch API starting (environment=%s)", settings.environment)
    try:
        async with async_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        logger.info("Database connection established")
    except Exception:
        # Do not abort startup: the container should come up and report
        # unhealthy rather than crash-loop while Postgres is still booting.
        logger.exception("Database unreachable at startup")

    yield

    await close_async_redis()
    await async_engine.dispose()
    logger.info("SurfaceWatch API stopped")


app = FastAPI(
    title=settings.api_title,
    version=settings.api_version,
    description=(
        "Attack Surface Management API. Every endpoint is scoped to the "
        "authenticated user's organisation."
    ),
    lifespan=lifespan,
    docs_url="/docs" if not settings.is_production else None,
    redoc_url="/redoc" if not settings.is_production else None,
)

# Middleware is added innermost-first: add_middleware prepends, so the last one
# added is the outermost layer. Read the block bottom-up to get the order a
# request actually passes through.
#
#   1. ErrorHandlingMiddleware  — innermost, wrapping the router. Catching here
#      rather than in the FastAPI exception handler is what puts the 500 inside
#      CORS and the security headers, so those still decorate it. See
#      core/errors.py for the full explanation.
#   2. CORSMiddleware           — decorates the 500 on its way back out.
#   3. SecurityHeadersMiddleware — outside CORS, so the headers land on preflight
#      replies and on responses CORS rejects too.
#   4. MetricsMiddleware        — inside RequestIdMiddleware so its logs carry
#      the request id, and outside SecurityHeaders/CORS/ErrorHandling so every
#      HTTP request (including preflight and caught 500s) is counted.
#   5. RequestIdMiddleware      — outermost, so the id is set before anything
#      below logs, and is attached to every response including the rejected and
#      synthesised ones.
app.add_middleware(ErrorHandlingMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(MetricsMiddleware)
app.add_middleware(RequestIdMiddleware)

app.include_router(auth.router)
app.include_router(sso.router)
app.include_router(alerts.router)
app.include_router(integrations.router)
app.include_router(audit.router)
app.include_router(domains.router)
app.include_router(scans.router)
app.include_router(schedules.router)
app.include_router(assets.router)
app.include_router(findings.router)
app.include_router(reports.router)


# --- Health -----------------------------------------------------------------


@app.get("/health", tags=["system"], summary="Liveness probe")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": settings.api_version}


@app.get("/metrics", tags=["system"], summary="Prometheus metrics", include_in_schema=False)
async def prometheus_metrics(request: Request) -> Response:
    return await render_metrics_response(request)


@app.get("/health/ready", tags=["system"], summary="Readiness probe")
async def readiness() -> JSONResponse:
    """Reports dependency health; returns 503 if anything the API needs is down."""
    checks: dict[str, str] = {}

    try:
        async with async_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        checks["database"] = f"error: {type(exc).__name__}"

    try:
        await async_redis().ping()
        checks["redis"] = "ok"
    except Exception as exc:
        checks["redis"] = f"error: {type(exc).__name__}"

    healthy = all(v == "ok" for v in checks.values())
    return JSONResponse(
        content={"status": "ready" if healthy else "degraded", "checks": checks},
        status_code=200 if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
    )


# --- WebSocket: live scan log stream ----------------------------------------


@app.websocket("/ws/scan/{scan_id}")
async def scan_log_stream(
    websocket: WebSocket,
    scan_id: uuid.UUID,
    token: str | None = Query(default=None, description="JWT access token"),
    replay: int = Query(default=200, ge=0, le=2000, description="Historical events to replay"),
) -> None:
    """Stream a scan's log lines in real time.

    The browser WebSocket API cannot set an Authorization header, so the access
    token arrives as a query parameter. It is validated exactly like an HTTP
    request, and the scan is then checked against the caller's organisation —
    a scan belonging to another tenant is indistinguishable from one that does
    not exist.
    """
    user = await authenticate_websocket(token)
    if user is None:
        await websocket.close(code=WS_UNAUTHORIZED, reason="Invalid or missing token")
        return

    async with AsyncSessionLocal() as db:
        scan = await db.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.org_id == user.org_id)
        )
        if scan is None:
            await websocket.close(code=WS_NOT_FOUND, reason="Scan not found")
            return
        already_finished = scan.status.is_terminal
        snapshot = {
            "type": "snapshot",
            "scan_id": str(scan.id),
            "status": scan.status.value,
            "target": scan.target,
            "stage": scan.current_stage,
            "progress": scan.progress,
            "assets_discovered": scan.assets_discovered,
            "findings_count": scan.findings_count,
        }

    await websocket.accept()
    channel = scan_channel(scan_id)
    pubsub = None

    try:
        await websocket.send_json(snapshot)

        # Subscribe *before* replaying history so events emitted during replay
        # are buffered by Redis rather than lost in the gap.
        pubsub = async_redis().pubsub(ignore_subscribe_messages=True)
        await pubsub.subscribe(channel)

        if replay:
            for event in await read_history(scan_id, limit=replay):
                await websocket.send_json(event)

        if already_finished:
            # Nothing more will be published; let the client close cleanly.
            await websocket.send_json(
                {"type": "end", "scan_id": str(scan_id), "status": snapshot["status"]}
            )
            return

        while True:
            try:
                message = await asyncio.wait_for(
                    pubsub.get_message(timeout=1.0), timeout=30.0
                )
            except asyncio.TimeoutError:
                # No traffic for 30s — ping so dead peers and idle proxies are
                # detected instead of hanging the connection open forever.
                await websocket.send_json({"type": "ping"})
                continue

            if message is None:
                continue

            data = message.get("data")
            if not data:
                continue

            try:
                event: dict[str, Any] = json.loads(data)
            except json.JSONDecodeError:
                logger.warning("dropping malformed event on %s", channel)
                continue

            await websocket.send_json(event)

            if event.get("type") == "end":
                break

    except WebSocketDisconnect:
        logger.debug("client disconnected from %s", channel)
    except redis.exceptions.RedisError:
        logger.exception("redis error while streaming %s", channel)
        try:
            await websocket.send_json(
                {"type": "error", "message": "Live stream interrupted; reload to resume"}
            )
        except Exception:
            pass
    except Exception:
        logger.exception("unexpected error streaming %s", channel)
    finally:
        if pubsub is not None:
            try:
                await pubsub.unsubscribe(channel)
                await pubsub.aclose()
            except Exception:
                pass
        # Close explicitly rather than leaving it to the framework, so a client
        # that has been sent the terminal "end" event sees the socket shut with
        # a normal close code instead of waiting on a half-open connection.
        try:
            await websocket.close()
        except Exception:
            pass


# --- Error handling ---------------------------------------------------------


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Backstop for exceptions raised *outside* ErrorHandlingMiddleware.

    Everything the router can throw is already caught a layer lower, by
    ErrorHandlingMiddleware, precisely so the response comes back out through
    CORS and the security headers. This handler only ever sees a failure in
    RequestIdMiddleware, SecurityHeadersMiddleware or CORSMiddleware — the three
    layers that sit outside it — and for those the headers were never going to
    be meaningful anyway.

    It logs the detail and returns the generic message, because stack traces and
    driver errors can disclose schema and infrastructure.
    """
    logger.exception("unhandled error on %s %s", request.method, request.url.path)
    return internal_error_response()


@app.get("/", tags=["system"], include_in_schema=False)
async def root() -> dict[str, str]:
    return {
        "name": settings.api_title,
        "version": settings.api_version,
        "docs": "/docs" if not settings.is_production else "disabled",
    }
