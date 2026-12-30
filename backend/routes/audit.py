"""Organisation security audit log endpoint (Admin+)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Query
from sqlalchemy import desc, func, select

from core.deps import AdminDep, DbDep, PaginationDep
from models import AuditLog
from schemas.audit import AuditLogOut
from schemas.common import PaginatedResponse

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get(
    "",
    response_model=PaginatedResponse[AuditLogOut],
    summary="List organisation audit events",
)
async def list_audit_logs(
    current: AdminDep,
    db: DbDep,
    page: PaginationDep,
    action: str | None = Query(default=None, description="Filter by exact action or prefix"),
    resource_type: str | None = Query(default=None),
    actor_user_id: uuid.UUID | None = Query(default=None),
) -> PaginatedResponse[AuditLogOut]:
    conditions = [AuditLog.org_id == current.org_id]
    if action:
        clean = action.strip()
        if clean.endswith("*"):
            conditions.append(AuditLog.action.like(f"{clean[:-1]}%"))
        else:
            conditions.append(AuditLog.action == clean)
    if resource_type:
        conditions.append(AuditLog.resource_type == resource_type.strip())
    if actor_user_id:
        conditions.append(AuditLog.actor_user_id == actor_user_id)

    total = await db.scalar(select(func.count(AuditLog.id)).where(*conditions)) or 0
    rows = await db.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(desc(AuditLog.created_at))
        .limit(page.limit)
        .offset(page.offset)
    )
    items = [AuditLogOut.model_validate(row) for row in rows]
    return PaginatedResponse[AuditLogOut](
        items=items, total=total, limit=page.limit, offset=page.offset
    )
