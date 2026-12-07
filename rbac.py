"""
Role-Based Access Control (RBAC) Matrix with Default-Deny Semantics (A-FR-03, A-SR-05).
Three roles: guest, researcher, admin.
Five protected operations: list_resources, download_resource, upload_resource, delete_resource, view_audit_logs.
"""
from typing import Dict, Set

ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "guest": {"list_resources"},
    "researcher": {"list_resources", "download_resource", "upload_resource"},
    "admin": {
        "list_resources",
        "download_resource",
        "upload_resource",
        "delete_resource",
        "view_audit_logs",
        "manage_users",
    },
}


def is_authorized(role: str, operation: str) -> bool:
    allowed_ops = ROLE_PERMISSIONS.get(role)
    if not allowed_ops:
        return False
    return operation in allowed_ops
