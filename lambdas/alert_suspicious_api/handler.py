"""Lambda function for alerting on suspicious AWS CloudTrail API calls."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Support both packaged Lambda layout and repository-root test imports.
_PARENT_DIR = str(Path(__file__).resolve().parents[1])
if _PARENT_DIR not in sys.path:
    sys.path.insert(0, _PARENT_DIR)

from common.alerting import extract_cloudtrail_context, log_event, publish_sns_alert  # noqa: E402

# Map high-risk CloudTrail API calls to severity and operational guidance.
SUSPICIOUS_API_CATALOG: dict[str, dict[str, str]] = {
    "DeleteBucketPublicAccessBlock": {
        "severity": "CRITICAL",
        "category": "S3 Exposure",
        "recommendation": "Verify actor authorization and immediately restore S3 Block Public Access.",
    },
    "PutBucketPublicAccessBlock": {
        "severity": "HIGH",
        "category": "S3 Exposure",
        "recommendation": "Inspect PublicAccessBlockConfiguration; ensure all four block settings are True.",
    },
    "PutBucketPolicy": {
        "severity": "HIGH",
        "category": "S3 Exposure",
        "recommendation": "Review bucket policy for Principal: '*' or unauthorized cross-account access.",
    },
    "PutBucketAcl": {
        "severity": "HIGH",
        "category": "S3 Exposure",
        "recommendation": "Check ACL grants for AllUsers or AuthenticatedUsers public access.",
    },
    "DeleteBucketEncryption": {
        "severity": "HIGH",
        "category": "Data Protection",
        "recommendation": "Re-enable default bucket encryption (SSE-S3 or SSE-KMS).",
    },
    "AuthorizeSecurityGroupIngress": {
        "severity": "HIGH",
        "category": "Network Exposure",
        "recommendation": "Inspect ingress CIDR ranges for 0.0.0.0/0 or ::/0 on sensitive ports.",
    },
    "StopLogging": {
        "severity": "CRITICAL",
        "category": "Defense Evasion",
        "recommendation": "Re-enable CloudTrail logging immediately and investigate actor credentials.",
    },
    "DeleteTrail": {
        "severity": "CRITICAL",
        "category": "Defense Evasion",
        "recommendation": "Recreate CloudTrail trail, preserve logs, and rotate actor IAM credentials.",
    },
    "CreateAccessKey": {
        "severity": "MEDIUM",
        "category": "Credential Access",
        "recommendation": "Confirm access key creation was approved via change management.",
    },
    "AttachUserPolicy": {
        "severity": "HIGH",
        "category": "Privilege Escalation",
        "recommendation": "Audit attached policy for administrative or wildcard permissions.",
    },
}


def _extract_target_resource(context: dict[str, Any]) -> str:
    """Identify the primary AWS resource targeted by the API call."""
    params = context.get("request_parameters") or {}
    for key in ("bucketName", "groupId", "name", "userName", "roleName", "trailName"):
        if params.get(key):
            return str(params[key])
    return "Unspecified"


def _classify_event(context: dict[str, Any]) -> dict[str, str]:
    """Return severity, category, and recommendation for a CloudTrail API call."""
    event_name = context["event_name"]
    if event_name in SUSPICIOUS_API_CATALOG:
        return SUSPICIOUS_API_CATALOG[event_name]
    return {
        "severity": "MEDIUM",
        "category": "Suspicious API Activity",
        "recommendation": "Review CloudTrail event details and verify with the resource owner.",
    }


def lambda_handler(event: dict[str, Any], _context: Any, sns_client: Any = None) -> dict[str, Any]:
    """Process an EventBridge CloudTrail API call event and publish an SNS security alert."""
    ctx = extract_cloudtrail_context(event)
    classification = _classify_event(ctx)
    target_resource = _extract_target_resource(ctx)

    # Flag failed unauthorized attempts separately in summary for analyst triage.
    status_label = "FAILED" if ctx.get("error_code") else "SUCCEEDED"
    severity = classification["severity"]
    subject = f"[{severity}] AWS Security Alert: {ctx['event_name']} ({status_label})"

    summary = (
        f"Suspicious AWS API call detected.\n"
        f"Severity: {severity} | Category: {classification['category']}\n"
        f"Action: {ctx['event_name']} ({status_label}) on {target_resource}\n"
        f"Actor: {ctx['actor_arn']} from {ctx['source_ip']}\n"
        f"Recommended Action: {classification['recommendation']}"
    )

    alert_details = {
        **ctx,
        "severity": severity,
        "category": classification["category"],
        "target_resource": target_resource,
        "status": status_label,
        "recommendation": classification["recommendation"],
        "environment": os.environ.get("ENVIRONMENT", "simulation"),
    }

    log_event(
        "INFO",
        "Evaluated suspicious API call",
        event_name=ctx["event_name"],
        severity=severity,
        target_resource=target_resource,
        actor_arn=ctx["actor_arn"],
    )

    message_id = publish_sns_alert(
        subject=subject,
        summary=summary,
        details=alert_details,
        sns_client=sns_client,
    )

    return {
        "statusCode": 200,
        "eventName": ctx["event_name"],
        "severity": severity,
        "targetResource": target_resource,
        "snsMessageId": message_id,
    }
