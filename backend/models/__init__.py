"""ORM model package.

Importing this module registers every table on ``Base.metadata`` — Alembic's
autogenerate and ``create_all`` both depend on that side effect.
"""

from models.api_key import ApiKey
from models.asset import Asset
from models.audit_log import AuditLog
from models.base import (
    AssetStatus,
    DomainVerificationStatus,
    FindingStatus,
    LogLevel,
    NotificationChannelType,
    ScanCadence,
    ScanStatus,
    Severity,
    UserRole,
)
from models.domain_verification import DomainVerification
from models.finding import Finding
from models.finding_comment import FindingComment
from models.invitation import OrgInvitation
from models.jira_integration import JiraIntegration
from models.notification_channel import NotificationChannel
from models.organisation import Organisation
from models.password_reset import PasswordResetToken
from models.refresh_session import RefreshSession
from models.report import Report
from models.scan import Scan, ScanLog
from models.scan_schedule import ScanSchedule
from models.sso_provider import SsoProvider
from models.user import User

__all__ = [
    "ApiKey",
    "Asset",
    "AssetStatus",
    "AuditLog",
    "DomainVerification",
    "DomainVerificationStatus",
    "Finding",
    "FindingComment",
    "FindingStatus",
    "JiraIntegration",
    "LogLevel",
    "NotificationChannel",
    "NotificationChannelType",
    "OrgInvitation",
    "Organisation",
    "PasswordResetToken",
    "RefreshSession",
    "Report",
    "Scan",
    "ScanCadence",
    "ScanLog",
    "ScanSchedule",
    "ScanStatus",
    "Severity",
    "SsoProvider",
    "User",
    "UserRole",
]
