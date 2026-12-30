"""Scan lifecycle: queue, monitor, cancel, inspect logs."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from core.audit import add_audit_log
from core.deps import AnalystDep, CurrentUserDep, DbDep, PaginationDep
from core.events import publish, terminal_event
from core.scoring import OutOfScopeError, assert_in_scope
from models import Organisation, Scan, ScanLog, ScanStatus
from schemas.common import Message, PaginatedResponse
from schemas.scan import ALL_MODULES, ScanCreate, ScanLogOut, ScanOut

router = APIRouter(prefix="/api/scans", tags=["scans"])

logger = logging.getLogger(__name__)


def _to_out(scan: Scan) -> ScanOut:
    out = ScanOut.model_validate(scan)
    out.duration_seconds = scan.duration_seconds
    return out


async def _get_scan_or_404(scan_id: uuid.UUID, org_id: uuid.UUID, db: AsyncSession) -> Scan:
    """Fetch a scan inside the caller's org.

    The ``org_id`` predicate is what makes cross-tenant access impossible: a
    valid id from another organisation is indistinguishable from a missing one.
    """
    scan = await db.scalar(select(Scan).where(Scan.id == scan_id, Scan.org_id == org_id))
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


async def _enforce_concurrency_cap(org_id: uuid.UUID, db: AsyncSession) -> None:
    """Guard against a single tenant saturating the worker pool."""
    active = await db.scalar(
        select(func.count(Scan.id)).where(
            Scan.org_id == org_id,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if (active or 0) >= settings.max_concurrent_scans_per_org:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"You already have {active} scans queued or running "
                f"(limit {settings.max_concurrent_scans_per_org}). Wait for one to finish."
            ),
        )


async def _persist_and_dispatch(
    *,
    db: AsyncSession,
    request: Request,
    current: AnalystDep,
    target: str,
    config: dict,
    action: str,
    dispatch_fn,
) -> ScanOut:
    scan = Scan(
        org_id=current.org_id,
        created_by=current.id,
        target=target,
        status=ScanStatus.QUEUED,
        config=config,
    )
    db.add(scan)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action=action,
        resource_type="scan",
        resource_id=scan.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"target": target},
    )
    await db.commit()
    await db.refresh(scan)

    try:
        task = dispatch_fn(scan)
    except Exception as exc:
        logger.exception("Failed to dispatch scan %s to the broker", scan.id)
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.now(timezone.utc)
        scan.error = f"Could not queue the scan: {exc.__class__.__name__}"
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The scan queue is unavailable right now. Please try again shortly.",
        ) from exc

    scan.celery_task_id = task.id
    await db.commit()
    await db.refresh(scan)
    return _to_out(scan)


@router.post(
    "",
    response_model=ScanOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue a new scan",
)
async def create_scan(
    body: ScanCreate, request: Request, current: AnalystDep, db: DbDep
) -> ScanOut:
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")

    # Authorisation check before a single packet leaves the box: the target
    # must fall inside a domain this tenant has verified.
    try:
        target = assert_in_scope(
            body.target, org.all_domains, allow_arbitrary=settings.allow_arbitrary_targets
        )
    except OutOfScopeError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    await _enforce_concurrency_cap(current.org_id, db)

    from workers.orchestrator import dispatch_scan

    return await _persist_and_dispatch(
        db=db,
        request=request,
        current=current,
        target=target,
        config=body.config.model_dump(),
        action="scan.created",
        dispatch_fn=lambda s: dispatch_scan(
            scan_id=s.id, org_id=current.org_id, target=target, config=s.config
        ),
    )


@router.post(
    "/sandbox",
    response_model=ScanOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue an isolated cyber-range sandbox scan (zero external traffic)",
)
async def create_sandbox_scan(
    request: Request, current: AnalystDep, db: DbDep
) -> ScanOut:
    """Launch a safe, deterministic scan against ``lab.democorp.example``.

    Designed for live evaluation without compromising the verified-domain scope
    gate: runs on real Celery workers, Redis Pub/Sub, WebSockets, and Postgres,
    while emitting zero network packets to any external host.
    """
    await _enforce_concurrency_cap(current.org_id, db)

    from workers.sandbox import SANDBOX_TARGET, dispatch_sandbox_scan

    sandbox_config = {
        "sandbox": True,
        "modules": list(ALL_MODULES),
        "port_profile": "top-1000",
        "enable_takeover_checks": True,
        "enable_http_checks": True,
    }
    return await _persist_and_dispatch(
        db=db,
        request=request,
        current=current,
        target=SANDBOX_TARGET,
        config=sandbox_config,
        action="scan.sandbox_created",
        dispatch_fn=lambda s: dispatch_sandbox_scan(
            scan_id=s.id, org_id=current.org_id, config=s.config
        ),
    )


@router.get("", response_model=PaginatedResponse[ScanOut], summary="List scans")
async def list_scans(
    current: CurrentUserDep,
    db: DbDep,
    page: PaginationDep,
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    target: str | None = Query(default=None, description="Substring match on target"),
) -> PaginatedResponse[ScanOut]:
    conditions = [Scan.org_id == current.org_id]
    if status_filter is not None:
        conditions.append(Scan.status == status_filter)
    if target:
        conditions.append(Scan.target.ilike(f"%{target}%"))

    total = await db.scalar(select(func.count(Scan.id)).where(*conditions)) or 0
    rows = await db.scalars(
        select(Scan)
        .where(*conditions)
        .order_by(desc(Scan.created_at))
        .limit(page.limit)
        .offset(page.offset)
    )
    return PaginatedResponse[ScanOut](
        items=[_to_out(s) for s in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.get("/stats", summary="Scan activity summary")
async def scan_stats(current: CurrentUserDep, db: DbDep) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=7)
    rows = await db.execute(
        select(Scan.status, func.count(Scan.id)).where(Scan.org_id == current.org_id).group_by(Scan.status)
    )
    by_status = {s.value: 0 for s in ScanStatus}
    for scan_status, count in rows:
        by_status[scan_status.value] = count

    last_7d = await db.scalar(
        select(func.count(Scan.id)).where(Scan.org_id == current.org_id, Scan.created_at >= since)
    )
    return {
        "by_status": by_status,
        "total": sum(by_status.values()),
        "last_7d": last_7d or 0,
        "active": by_status[ScanStatus.QUEUED.value] + by_status[ScanStatus.RUNNING.value],
    }


@router.get("/{scan_id}", response_model=ScanOut, summary="Get one scan")
async def get_scan(scan_id: uuid.UUID, current: CurrentUserDep, db: DbDep) -> ScanOut:
    return _to_out(await _get_scan_or_404(scan_id, current.org_id, db))


@router.get(
    "/{scan_id}/logs",
    response_model=PaginatedResponse[ScanLogOut],
    summary="Persisted log lines for a scan",
)
async def get_scan_logs(
    scan_id: uuid.UUID,
    current: CurrentUserDep,
    db: DbDep,
    page: PaginationDep,
) -> PaginatedResponse[ScanLogOut]:
    await _get_scan_or_404(scan_id, current.org_id, db)

    total = await db.scalar(select(func.count(ScanLog.id)).where(ScanLog.scan_id == scan_id)) or 0
    rows = await db.scalars(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id)
        .order_by(ScanLog.timestamp)
        .limit(page.limit)
        .offset(page.offset)
    )
    return PaginatedResponse[ScanLogOut](
        items=[ScanLogOut.model_validate(r) for r in rows],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@router.post("/{scan_id}/cancel", response_model=ScanOut, summary="Cancel a running scan")
async def cancel_scan(
    scan_id: uuid.UUID, request: Request, current: AnalystDep, db: DbDep
) -> ScanOut:
    scan = await _get_scan_or_404(scan_id, current.org_id, db)
    if scan.status.is_terminal:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan is already {scan.status.value}",
        )

    if scan.celery_task_id:
        from workers.celery_app import celery_app

        celery_app.control.revoke(scan.celery_task_id, terminate=True, signal="SIGTERM")

    scan.status = ScanStatus.CANCELLED
    scan.completed_at = datetime.now(timezone.utc)
    scan.current_stage = None
    add_audit_log(
        db,
        org_id=current.org_id,
        action="scan.cancelled",
        resource_type="scan",
        resource_id=scan.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"target": scan.target},
    )
    await db.commit()
    await db.refresh(scan)

    # Unblock any WebSocket clients still waiting on this channel.
    publish(scan.id, terminal_event(scan.id, ScanStatus.CANCELLED.value))
    return _to_out(scan)


@router.delete("/{scan_id}", response_model=Message, summary="Delete a scan and its logs")
async def delete_scan(
    scan_id: uuid.UUID, request: Request, current: AnalystDep, db: DbDep
) -> Message:
    scan = await _get_scan_or_404(scan_id, current.org_id, db)
    if scan.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cancel the scan before deleting it",
        )
    add_audit_log(
        db,
        org_id=current.org_id,
        action="scan.deleted",
        resource_type="scan",
        resource_id=scan.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"target": scan.target},
    )
    await db.delete(scan)
    await db.commit()
    return Message(detail="Scan deleted")
