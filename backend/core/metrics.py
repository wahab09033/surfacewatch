"""Lightweight Prometheus telemetry middleware and /metrics exporter."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict

from fastapi import HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from config import settings
from db.database import AsyncSessionLocal
from models import Asset, Finding, FindingStatus, Scan, ScanStatus

_UUID_SEG_RE = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_NUM_SEG_RE = re.compile(r"/\d+\b")
_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

_LOCK = threading.Lock()
_REQUEST_COUNTS: dict[tuple[str, str, str], int] = defaultdict(int)
_DURATION_SUM: dict[tuple[str, str], float] = defaultdict(float)
_DURATION_COUNT: dict[tuple[str, str], int] = defaultdict(int)
_DURATION_BUCKETS: dict[tuple[str, str, float], int] = defaultdict(int)


def _normalise_path(path: str) -> str:
    cleaned = _UUID_SEG_RE.sub("/{id}", path)
    return _NUM_SEG_RE.sub("/{id}", cleaned)


def _escape_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class MetricsMiddleware(BaseHTTPMiddleware):
    """Records HTTP request counts and duration histograms for Prometheus."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path == "/metrics":
            return await call_next(request)

        start = time.perf_counter()
        status_code = "500"
        try:
            response = await call_next(request)
            status_code = str(response.status_code)
            return response
        finally:
            elapsed = max(0.0, time.perf_counter() - start)
            method = request.method.upper()
            norm_path = _normalise_path(request.url.path)
            with _LOCK:
                _REQUEST_COUNTS[(method, norm_path, status_code)] += 1
                _DURATION_SUM[(method, norm_path)] += elapsed
                _DURATION_COUNT[(method, norm_path)] += 1
                for le in _BUCKETS:
                    if elapsed <= le:
                        _DURATION_BUCKETS[(method, norm_path, le)] += 1


async def render_metrics_response(request: Request) -> Response:
    """Serve OpenMetrics / Prometheus text format 0.0.4."""
    if not settings.metrics_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Metrics disabled")

    required_token = settings.metrics_token.strip()
    if required_token:
        auth = request.headers.get("authorization", "")
        if auth != f"Bearer {required_token}":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid metrics token")

    lines: list[str] = [
        "# HELP surfacewatch_http_requests_total Total HTTP requests processed by the API.",
        "# TYPE surfacewatch_http_requests_total counter",
    ]
    with _LOCK:
        for (method, path, code), count in sorted(_REQUEST_COUNTS.items()):
            lines.append(
                f'surfacewatch_http_requests_total{{method="{_escape_label(method)}",path="{_escape_label(path)}",status="{_escape_label(code)}"}} {count}'
            )

        lines.extend(
            [
                "# HELP surfacewatch_http_request_duration_seconds HTTP request latency histogram.",
                "# TYPE surfacewatch_http_request_duration_seconds histogram",
            ]
        )
        for (method, path), total_count in sorted(_DURATION_COUNT.items()):
            m = _escape_label(method)
            p = _escape_label(path)
            for le in _BUCKETS:
                b_cnt = _DURATION_BUCKETS.get((method, path, le), 0)
                lines.append(
                    f'surfacewatch_http_request_duration_seconds_bucket{{method="{m}",path="{p}",le="{le}"}} {b_cnt}'
                )
            lines.append(
                f'surfacewatch_http_request_duration_seconds_bucket{{method="{m}",path="{p}",le="+Inf"}} {total_count}'
            )
            lines.append(
                f'surfacewatch_http_request_duration_seconds_sum{{method="{m}",path="{p}"}} {_DURATION_SUM[(method, path)]:.6f}'
            )
            lines.append(
                f'surfacewatch_http_request_duration_seconds_count{{method="{m}",path="{p}"}} {total_count}'
            )

    # Best-effort operational inventory gauges across tenants
    try:
        async with AsyncSessionLocal() as db:
            assets_total = await db.scalar(select(func.count(Asset.id))) or 0
            findings_open = (
                await db.scalar(
                    select(func.count(Finding.id)).where(
                        Finding.status.in_(
                            [FindingStatus.OPEN, FindingStatus.TRIAGED, FindingStatus.CONFIRMED]
                        )
                    )
                )
                or 0
            )
            scans_running = (
                await db.scalar(
                    select(func.count(Scan.id)).where(
                        Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING])
                    )
                )
                or 0
            )
            scans_total = await db.scalar(select(func.count(Scan.id))) or 0

        lines.extend(
            [
                "# HELP surfacewatch_assets_total Total tracked assets in the database.",
                "# TYPE surfacewatch_assets_total gauge",
                f"surfacewatch_assets_total {assets_total}",
                "# HELP surfacewatch_findings_open Total unresolved findings across organisations.",
                "# TYPE surfacewatch_findings_open gauge",
                f"surfacewatch_findings_open {findings_open}",
                "# HELP surfacewatch_scans_running Active queued or running scans.",
                "# TYPE surfacewatch_scans_running gauge",
                f"surfacewatch_scans_running {scans_running}",
                "# HELP surfacewatch_scans_total Total historical scans recorded.",
                "# TYPE surfacewatch_scans_total gauge",
                f"surfacewatch_scans_total {scans_total}",
            ]
        )
    except Exception:
        pass

    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
