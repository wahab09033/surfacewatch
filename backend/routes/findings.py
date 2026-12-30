"""Findings: triage queue, vulnerability detail, ownership, SLA due dates, and comments."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import case, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.audit import add_audit_log
from core.crypto import DecryptionError, decrypt_secret
from core.deps import AnalystDep, CurrentUserDep, DbDep, PaginationDep
from models import Asset, Finding, FindingComment, FindingStatus, JiraIntegration, Severity, User, UserRole
from schemas.common import Message, PaginatedResponse
from schemas.finding import (
    FindingCommentCreate,
    FindingCommentOut,
    FindingCreate,
    FindingOut,
    FindingStatsOut,
    FindingUpdate,
)
from services.ai_remediation import SOURCE_ANALYST
from services.jira import JiraError, create_jira_issue

router = APIRouter(prefix="/api/findings", tags=["findings"])

_OPEN_STATUSES = [FindingStatus.OPEN, FindingStatus.TRIAGED, FindingStatus.CONFIRMED]

_SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


async def _get_finding_or_404(finding_id: uuid.UUID, org_id: uuid.UUID, db: AsyncSession) -> Finding:
    finding = await db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == org_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


async def _enrich_single_finding(
    finding: Finding, org_id: uuid.UUID, db: AsyncSession
) -> FindingOut:
    out = FindingOut.model_validate(finding)
    if finding.asset_id:
        out.asset_hostname = await db.scalar(
            select(Asset.hostname).where(Asset.id == finding.asset_id, Asset.org_id == org_id)
        )
    if finding.assignee_id:
        assignee = await db.execute(
            select(User.email, User.full_name).where(
                User.id == finding.assignee_id, User.org_id == org_id
            )
        )
        row = assignee.first()
        if row is not None:
            out.assignee_email = row[0]
            out.assignee_name = row[1]
    out.comment_count = (
        await db.scalar(
            select(func.count(FindingComment.id)).where(
                FindingComment.finding_id == finding.id,
                FindingComment.org_id == org_id,
            )
        )
        or 0
    )
    return out


@router.get("", response_model=PaginatedResponse[FindingOut], summary="List findings")
async def list_findings(
    current: CurrentUserDep,
    db: DbDep,
    page: PaginationDep,
    severity: list[Severity] | None = Query(default=None),
    status_filter: list[FindingStatus] | None = Query(default=None, alias="status"),
    asset_id: uuid.UUID | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    cve_id: str | None = Query(default=None),
    assignee_id: uuid.UUID | None = Query(default=None),
    unassigned: bool = Query(default=False),
    overdue: bool = Query(default=False),
    search: str | None = Query(default=None, description="Match title or description"),
    open_only: bool = Query(default=False),
    sort: str = Query(
        default="severity", pattern="^(severity|cvss|created|last_seen|due_at)$"
    ),
) -> PaginatedResponse[FindingOut]:
    conditions = [Finding.org_id == current.org_id]
    if severity:
        conditions.append(Finding.severity.in_(severity))
    if status_filter:
        conditions.append(Finding.status.in_(status_filter))
    if open_only:
        conditions.append(Finding.status.in_(_OPEN_STATUSES))
    if asset_id:
        conditions.append(Finding.asset_id == asset_id)
    if scan_id:
        conditions.append(Finding.scan_id == scan_id)
    if cve_id:
        conditions.append(Finding.cve_id == cve_id.upper())
    if assignee_id:
        conditions.append(Finding.assignee_id == assignee_id)
    if unassigned:
        conditions.append(Finding.assignee_id.is_(None))
    if overdue:
        conditions.append(Finding.due_at.isnot(None))
        conditions.append(Finding.due_at < datetime.now(timezone.utc))
        conditions.append(Finding.status.in_(_OPEN_STATUSES))
    if search:
        pattern = f"%{search}%"
        conditions.append(Finding.title.ilike(pattern) | Finding.description.ilike(pattern))

    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=0)
    order = {
        "severity": (
            desc(severity_rank),
            desc(func.coalesce(Finding.cvss_score, 0.0)),
            desc(Finding.created_at),
        ),
        "cvss": (desc(Finding.cvss_score).nullslast(),),
        "created": (desc(Finding.created_at),),
        "last_seen": (desc(Finding.last_seen).nullslast(),),
        "due_at": (Finding.due_at.asc().nullslast(), desc(severity_rank)),
    }[sort]

    total = await db.scalar(select(func.count(Finding.id)).where(*conditions)) or 0

    assignee_user = aliased(User)
    comment_counts = (
        select(
            FindingComment.finding_id.label("finding_id"),
            func.count(FindingComment.id).label("comment_count"),
        )
        .where(FindingComment.org_id == current.org_id)
        .group_by(FindingComment.finding_id)
        .subquery()
    )

    rows = await db.execute(
        select(
            Finding,
            Asset.hostname,
            assignee_user.email,
            assignee_user.full_name,
            comment_counts.c.comment_count,
        )
        .outerjoin(Asset, (Asset.id == Finding.asset_id) & (Asset.org_id == current.org_id))
        .outerjoin(
            assignee_user,
            (assignee_user.id == Finding.assignee_id)
            & (assignee_user.org_id == current.org_id),
        )
        .outerjoin(comment_counts, comment_counts.c.finding_id == Finding.id)
        .where(*conditions)
        .order_by(*order)
        .limit(page.limit)
        .offset(page.offset)
    )

    items = []
    for finding, hostname, assignee_email, assignee_name, comment_cnt in rows:
        item = FindingOut.model_validate(finding)
        item.asset_hostname = hostname
        item.assignee_email = assignee_email
        item.assignee_name = assignee_name
        item.comment_count = comment_cnt or 0
        items.append(item)

    return PaginatedResponse[FindingOut](
        items=items, total=total, limit=page.limit, offset=page.offset
    )


@router.post(
    "",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
    summary="Record a finding manually",
)
async def create_finding(
    body: FindingCreate, request: Request, current: AnalystDep, db: DbDep
) -> FindingOut:
    if body.asset_id:
        asset = await db.scalar(
            select(Asset).where(Asset.id == body.asset_id, Asset.org_id == current.org_id)
        )
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    severity = body.severity or Severity.from_cvss(body.cvss_score)
    now = datetime.now(timezone.utc)

    finding = Finding(
        org_id=current.org_id,
        asset_id=body.asset_id,
        title=body.title,
        cve_id=body.cve_id.upper() if body.cve_id else None,
        cvss_score=body.cvss_score,
        severity=severity,
        description=body.description,
        remediation=body.remediation,
        references=body.references,
        status=FindingStatus.CONFIRMED,
        source="manual",
        fingerprint=Finding.build_fingerprint(
            asset_id=body.asset_id, title=body.title, cve_id=body.cve_id
        ),
        first_seen=now,
        last_seen=now,
    )
    db.add(finding)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.created",
        resource_type="finding",
        resource_id=finding.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"title": finding.title, "severity": finding.severity.value},
    )
    await db.commit()
    await db.refresh(finding)
    return await _enrich_single_finding(finding, current.org_id, db)


@router.get("/stats", response_model=FindingStatsOut, summary="Finding summary")
async def finding_stats(current: CurrentUserDep, db: DbDep) -> FindingStatsOut:
    total = (
        await db.scalar(select(func.count(Finding.id)).where(Finding.org_id == current.org_id)) or 0
    )
    open_count = (
        await db.scalar(
            select(func.count(Finding.id)).where(
                Finding.org_id == current.org_id, Finding.status.in_(_OPEN_STATUSES)
            )
        )
        or 0
    )

    sev_rows = await db.execute(
        select(Finding.severity, func.count(Finding.id))
        .where(Finding.org_id == current.org_id)
        .group_by(Finding.severity)
    )
    by_severity = {s.value: 0 for s in Severity}
    for sev, count in sev_rows:
        by_severity[sev.value] = count

    status_rows = await db.execute(
        select(Finding.status, func.count(Finding.id))
        .where(Finding.org_id == current.org_id)
        .group_by(Finding.status)
    )
    by_status = {s.value: 0 for s in FindingStatus}
    for st, count in status_rows:
        by_status[st.value] = count

    cve_rows = await db.execute(
        select(Finding.cve_id, func.count(Finding.id).label("cnt"), func.max(Finding.cvss_score))
        .where(Finding.org_id == current.org_id, Finding.cve_id.isnot(None))
        .group_by(Finding.cve_id)
        .order_by(desc("cnt"))
        .limit(10)
    )
    top_cves = [
        {"cve_id": cve, "count": count, "cvss_score": score} for cve, count, score in cve_rows
    ]

    mean_cvss = await db.scalar(
        select(func.avg(Finding.cvss_score)).where(
            Finding.org_id == current.org_id, Finding.cvss_score.isnot(None)
        )
    )

    return FindingStatsOut(
        total=total,
        open=open_count,
        by_severity=by_severity,
        by_status=by_status,
        top_cves=top_cves,
        mean_cvss=round(float(mean_cvss), 2) if mean_cvss is not None else None,
    )


@router.get("/{finding_id}", response_model=FindingOut, summary="Get one finding")
async def get_finding(finding_id: uuid.UUID, current: CurrentUserDep, db: DbDep) -> FindingOut:
    finding = await _get_finding_or_404(finding_id, current.org_id, db)
    return await _enrich_single_finding(finding, current.org_id, db)


@router.patch("/{finding_id}", response_model=FindingOut, summary="Triage a finding")
async def update_finding(
    finding_id: uuid.UUID,
    body: FindingUpdate,
    request: Request,
    current: AnalystDep,
    db: DbDep,
) -> FindingOut:
    finding = await _get_finding_or_404(finding_id, current.org_id, db)

    data = body.model_dump(exclude_unset=True)
    if "assignee_id" in data and data["assignee_id"] is not None:
        assignee = await db.scalar(
            select(User).where(
                User.id == data["assignee_id"],
                User.org_id == current.org_id,
                User.is_active.is_(True),
            )
        )
        if assignee is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Assignee not found in this organisation",
            )

    notes = data.pop("notes", None)
    remediation_changed = "remediation" in data and (data["remediation"] or "").strip() != (
        finding.remediation or ""
    ).strip()
    changed_fields = sorted([*data.keys(), *(["notes"] if notes is not None else [])])

    for field, value in data.items():
        setattr(finding, field, value)

    if notes or remediation_changed:
        evidence = dict(finding.evidence or {})
        if notes:
            evidence["analyst_notes"] = notes
        if remediation_changed:
            evidence["remediation_source"] = SOURCE_ANALYST
            evidence["remediation_model"] = None
            evidence["remediation_confidence"] = None
            evidence["remediation_uncertain"] = []
        finding.evidence = evidence

    if body.status is not None:
        closed = {
            FindingStatus.REMEDIATED,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.ACCEPTED_RISK,
        }
        finding.resolved_at = datetime.now(timezone.utc) if body.status in closed else None

    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.updated",
        resource_type="finding",
        resource_id=finding.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={
            "changed_fields": changed_fields,
            "status": finding.status.value,
            "severity": finding.severity.value,
            "assignee_id": str(finding.assignee_id) if finding.assignee_id else None,
        },
    )
    await db.commit()
    await db.refresh(finding)
    return await _enrich_single_finding(finding, current.org_id, db)


@router.delete("/{finding_id}", response_model=Message, summary="Delete a finding")
async def delete_finding(
    finding_id: uuid.UUID, request: Request, current: AnalystDep, db: DbDep
) -> Message:
    finding = await _get_finding_or_404(finding_id, current.org_id, db)
    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.deleted",
        resource_type="finding",
        resource_id=finding.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"title": finding.title},
    )
    await db.delete(finding)
    await db.commit()
    return Message(detail="Finding deleted")


# --- Finding comments -------------------------------------------------------


@router.get(
    "/{finding_id}/comments",
    response_model=list[FindingCommentOut],
    summary="List analyst comments on a finding",
)
async def list_comments(
    finding_id: uuid.UUID, current: CurrentUserDep, db: DbDep
) -> list[FindingComment]:
    await _get_finding_or_404(finding_id, current.org_id, db)
    rows = await db.scalars(
        select(FindingComment)
        .where(
            FindingComment.finding_id == finding_id,
            FindingComment.org_id == current.org_id,
        )
        .order_by(FindingComment.created_at)
    )
    return list(rows)


@router.post(
    "/{finding_id}/comments",
    response_model=FindingCommentOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add a comment to a finding",
)
async def add_comment(
    finding_id: uuid.UUID,
    body: FindingCommentCreate,
    request: Request,
    current: AnalystDep,
    db: DbDep,
) -> FindingComment:
    finding = await _get_finding_or_404(finding_id, current.org_id, db)
    author = await db.scalar(select(User).where(User.id == current.id))
    comment = FindingComment(
        org_id=current.org_id,
        finding_id=finding.id,
        author_id=current.id,
        author_email=current.email,
        author_name=author.full_name if author else None,
        body=body.body.strip(),
    )
    db.add(comment)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.comment_added",
        resource_type="finding",
        resource_id=finding.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"comment_id": str(comment.id)},
    )
    await db.commit()
    await db.refresh(comment)
    return comment


@router.delete(
    "/{finding_id}/comments/{comment_id}",
    response_model=Message,
    summary="Delete a finding comment",
)
async def delete_comment(
    finding_id: uuid.UUID,
    comment_id: uuid.UUID,
    request: Request,
    current: AnalystDep,
    db: DbDep,
) -> Message:
    comment = await db.scalar(
        select(FindingComment).where(
            FindingComment.id == comment_id,
            FindingComment.finding_id == finding_id,
            FindingComment.org_id == current.org_id,
        )
    )
    if comment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Comment not found")
    if comment.author_id != current.id and not current.role.at_least(UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the comment author or an admin can delete this comment",
        )
    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.comment_deleted",
        resource_type="finding",
        resource_id=finding_id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"comment_id": str(comment.id)},
    )
    await db.delete(comment)
    await db.commit()
    return Message(detail="Comment deleted")


@router.post(
    "/{finding_id}/jira",
    response_model=FindingOut,
    summary="Export a finding to Jira Cloud",
)
async def export_finding_to_jira(
    finding_id: uuid.UUID,
    request: Request,
    current: AnalystDep,
    db: DbDep,
    force: bool = Query(default=False, description="Create a new issue even if one is already linked"),
) -> FindingOut:
    finding = await _get_finding_or_404(finding_id, current.org_id, db)
    if finding.external_ticket_key and not force:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Finding is already linked to Jira issue {finding.external_ticket_key}",
        )

    integration = await db.scalar(
        select(JiraIntegration).where(
            JiraIntegration.org_id == current.org_id,
            JiraIntegration.is_enabled.is_(True),
        )
    )
    if integration is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Jira Cloud integration is not configured or is disabled for this organisation",
        )

    try:
        api_token = decrypt_secret(integration.api_token_encrypted)
    except DecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored Jira API token cannot be decrypted",
        ) from exc

    hostname = (
        await db.scalar(select(Asset.hostname).where(Asset.id == finding.asset_id))
        if finding.asset_id
        else None
    )

    try:
        key, url = await create_jira_issue(
            base_url=integration.base_url,
            user_email=integration.user_email,
            api_token=api_token,
            project_key=integration.project_key,
            issue_type=integration.issue_type,
            finding=finding,
            hostname=hostname,
        )
    except JiraError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    finding.external_ticket_key = key
    finding.external_ticket_url = url
    add_audit_log(
        db,
        org_id=current.org_id,
        action="finding.jira_exported",
        resource_type="finding",
        resource_id=finding.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"issue_key": key, "issue_url": url},
    )
    await db.commit()
    await db.refresh(finding)
    return await _enrich_single_finding(finding, current.org_id, db)
