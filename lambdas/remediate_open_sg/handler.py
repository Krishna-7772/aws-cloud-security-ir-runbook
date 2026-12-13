"""Automated Playbook 2: Remediate overly permissive Security Group ingress rules."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

_PARENT_DIR = str(Path(__file__).resolve().parents[1])
if _PARENT_DIR not in sys.path:
    sys.path.insert(0, _PARENT_DIR)

from common.alerting import (  # noqa: E402
    ClientError,
    boto3,
    extract_cloudtrail_context,
    log_event,
    publish_sns_alert,
)

OPEN_IPV4_CIDR = "0.0.0.0/0"
OPEN_IPV6_CIDR = "::/0"
DEFAULT_SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 27017, 6379}


def _parse_sensitive_ports() -> set[int]:
    """Load sensitive ports from SENSITIVE_PORTS env var or fall back to defaults."""
    raw = os.environ.get("SENSITIVE_PORTS", "").strip()
    if not raw:
        return DEFAULT_SENSITIVE_PORTS
    return {int(port.strip()) for port in raw.split(",") if port.strip().isdigit()}


def _is_risky_permission(perm: dict[str, Any], sensitive_ports: set[int]) -> bool:
    """Return True if an IP permission exposes all traffic or a sensitive port to the internet."""
    has_open_cidr = any(r.get("CidrIp") == OPEN_IPV4_CIDR for r in perm.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == OPEN_IPV6_CIDR for r in perm.get("Ipv6Ranges", [])
    )
    if not has_open_cidr:
        return False

    ip_protocol = str(perm.get("IpProtocol", ""))
    if ip_protocol == "-1":
        return True

    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return True

    return any(from_port <= port <= to_port for port in sensitive_ports)


def _build_revoke_permission(perm: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal IpPermission object containing only the offending 0.0.0.0/0 or ::/0 ranges."""
    revoked: dict[str, Any] = {"IpProtocol": perm["IpProtocol"]}
    if "FromPort" in perm:
        revoked["FromPort"] = perm["FromPort"]
    if "ToPort" in perm:
        revoked["ToPort"] = perm["ToPort"]

    open_v4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4_CIDR]
    open_v6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_IPV6_CIDR]
    if open_v4:
        revoked["IpRanges"] = open_v4
    if open_v6:
        revoked["Ipv6Ranges"] = open_v6
    return revoked


def lambda_handler(
    event: dict[str, Any],
    _context: Any,
    ec2_client: Any = None,
    sns_client: Any = None,
) -> dict[str, Any]:
    """Inspect a Security Group and revoke overly permissive internet-facing ingress rules."""
    ctx = extract_cloudtrail_context(event)
    params = ctx.get("request_parameters") or {}
    group_id = params.get("groupId") or event.get("groupId")

    if not group_id:
        log_event("WARNING", "No groupId found in event; skipping SG remediation", event=event)
        return {"statusCode": 400, "remediated": False, "reason": "Missing groupId"}

    ec2 = ec2_client or boto3.client("ec2")
    sensitive_ports = _parse_sensitive_ports()

    try:
        response = ec2.describe_security_groups(GroupIds=[group_id])
        groups = response.get("SecurityGroups", [])
        if not groups:
            return {"statusCode": 404, "remediated": False, "groupId": group_id, "reason": "NotFound"}

        permissions = groups[0].get("IpPermissions", [])
        to_revoke = [
            _build_revoke_permission(perm)
            for perm in permissions
            if _is_risky_permission(perm, sensitive_ports)
        ]

        if not to_revoke:
            log_event("INFO", "No overly permissive ingress rules found", group_id=group_id)
            return {"statusCode": 200, "remediated": False, "groupId": group_id, "revokedRules": []}

        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=to_revoke)
    except ClientError as exc:
        log_event("ERROR", "Security Group auto-remediation failed", group_id=group_id, error=str(exc))
        publish_sns_alert(
            subject=f"[ACTION REQUIRED] SG Auto-Remediation Failed: {group_id}",
            summary=(
                f"Automated remediation failed for Security Group '{group_id}'.\n"
                f"Follow manual intervention guidelines in the runbook immediately.\n"
                f"Error: {exc}"
            ),
            details={"group_id": group_id, "cloudtrail_context": ctx, "error": str(exc)},
            sns_client=sns_client,
        )
        raise

    log_event("INFO", "Revoked overly permissive SG ingress rules", group_id=group_id, count=len(to_revoke))
    publish_sns_alert(
        subject=f"[REMEDIATED] Open Security Group Rule Revoked: {group_id}",
        summary=(
            f"Automated Playbook 2 revoked {len(to_revoke)} overly permissive ingress rule(s) "
            f"on Security Group '{group_id}'.\n"
            f"Triggered by: {ctx['event_name']} ({ctx['actor_arn']})"
        ),
        details={
            "group_id": group_id,
            "revoked_rules": to_revoke,
            "cloudtrail_context": ctx,
        },
        sns_client=sns_client,
    )

    return {
        "statusCode": 200,
        "remediated": True,
        "groupId": group_id,
        "revokedRules": to_revoke,
    }
