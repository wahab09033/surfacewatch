"""Per-organisation integrations (Jira Cloud)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from core.audit import add_audit_log
from core.crypto import DecryptionError, decrypt_secret, encrypt_secret
from core.deps import AdminDep, CurrentUser, DbDep, require_session_role
from models import JiraIntegration, UserRole
from schemas.common import Message
from schemas.integration import JiraConfigIn, JiraConfigOut
from services.jira import JiraError, test_jira_connection

router = APIRouter(prefix="/api/integrations", tags=["integrations"])

_AdminSession = Depends(require_session_role(UserRole.ADMIN))


def _to_jira_out(row: JiraIntegration) -> JiraConfigOut:
    return JiraConfigOut(
        id=row.id,
        org_id=row.org_id,
        base_url=row.base_url,
        user_email=row.user_email,
        api_token_configured=bool(row.api_token_encrypted),
        project_key=row.project_key,
        issue_type=row.issue_type,
        is_enabled=row.is_enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.get("/jira", response_model=JiraConfigOut | None, summary="Get Jira Cloud integration config")
async def get_jira_config(current: AdminDep, db: DbDep) -> JiraConfigOut | None:
    row = await db.scalar(select(JiraIntegration).where(JiraIntegration.org_id == current.org_id))
    return _to_jira_out(row) if row is not None else None


@router.put("/jira", response_model=JiraConfigOut, summary="Configure Jira Cloud integration")
async def upsert_jira_config(
    body: JiraConfigIn,
    request: Request,
    db: DbDep,
    current: CurrentUser = _AdminSession,
) -> JiraConfigOut:
    row = await db.scalar(select(JiraIntegration).where(JiraIntegration.org_id == current.org_id))
    if row is None:
        if not body.api_token or not body.api_token.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="API token is required when configuring Jira",
            )
        row = JiraIntegration(
            org_id=current.org_id,
            base_url=body.base_url,
            user_email=body.user_email.lower(),
            api_token_encrypted=encrypt_secret(body.api_token.strip()),
            project_key=body.project_key,
            issue_type=body.issue_type.strip(),
            is_enabled=body.is_enabled,
        )
        db.add(row)
    else:
        row.base_url = body.base_url
        row.user_email = body.user_email.lower()
        if body.api_token and body.api_token.strip():
            row.api_token_encrypted = encrypt_secret(body.api_token.strip())
        row.project_key = body.project_key
        row.issue_type = body.issue_type.strip()
        row.is_enabled = body.is_enabled

    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="jira.configured",
        resource_type="jira_integration",
        resource_id=row.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"project_key": row.project_key, "is_enabled": row.is_enabled},
    )
    await db.commit()
    await db.refresh(row)
    return _to_jira_out(row)


@router.post("/jira/test", response_model=Message, summary="Verify Jira credentials")
async def verify_jira_config(current: AdminDep, db: DbDep) -> Message:
    row = await db.scalar(select(JiraIntegration).where(JiraIntegration.org_id == current.org_id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Jira is not configured")
    try:
        token = decrypt_secret(row.api_token_encrypted)
        display_name = await test_jira_connection(
            base_url=row.base_url,
            user_email=row.user_email,
            api_token=token,
        )
    except DecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored Jira API token cannot be decrypted",
        ) from exc
    except JiraError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return Message(detail=f"Connected to Jira as {display_name}.")


@router.delete("/jira", response_model=Message, summary="Remove Jira Cloud integration")
async def delete_jira_config(
    request: Request,
    db: DbDep,
    current: CurrentUser = _AdminSession,
) -> Message:
    row = await db.scalar(select(JiraIntegration).where(JiraIntegration.org_id == current.org_id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Jira is not configured")
    add_audit_log(
        db,
        org_id=current.org_id,
        action="jira.deleted",
        resource_type="jira_integration",
        resource_id=row.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
    )
    await db.delete(row)
    await db.commit()
    return Message(detail="Jira integration removed.")
