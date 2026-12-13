"""Shared utilities for security alerting and remediation Lambda functions."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:  # Allows local unit testing with mocked clients when boto3 is not installed.
    boto3 = None  # type: ignore[assignment]

    class ClientError(Exception):
        """Fallback ClientError for local environments without botocore."""

        def __init__(self, error_response: dict[str, Any], operation_name: str) -> None:
            self.response = error_response
            self.operation_name = operation_name
            super().__init__(str(error_response))

logger = logging.getLogger("security_automation")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO").upper())


def log_event(level: str, message: str, **fields: Any) -> None:
    """Emit a structured JSON log line for CloudWatch Logs Insights."""
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level.upper(),
        "message": message,
        **fields,
    }
    log_fn = getattr(logger, level.lower(), logger.info)
    log_fn(json.dumps(payload, default=str))


def extract_cloudtrail_context(event: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized actor, event, and resource metadata from an EventBridge CloudTrail event."""
    detail = event.get("detail", {})
    user_identity = detail.get("userIdentity", {})
    session_context = user_identity.get("sessionContext", {})
    session_issuer = session_context.get("sessionIssuer", {})

    actor_arn = (
        user_identity.get("arn")
        or session_issuer.get("arn")
        or user_identity.get("principalId")
        or "Unknown"
    )

    return {
        "account_id": event.get("account") or detail.get("recipientAccountId") or "Unknown",
        "region": event.get("region") or detail.get("awsRegion") or "Unknown",
        "event_time": detail.get("eventTime") or event.get("time") or datetime.now(timezone.utc).isoformat(),
        "event_name": detail.get("eventName", "Unknown"),
        "event_source": detail.get("eventSource", "Unknown"),
        "event_id": detail.get("eventID", "Unknown"),
        "actor_type": user_identity.get("type", "Unknown"),
        "actor_arn": actor_arn,
        "source_ip": detail.get("sourceIPAddress", "Unknown"),
        "user_agent": detail.get("userAgent", "Unknown"),
        "request_parameters": detail.get("requestParameters") or {},
        "response_elements": detail.get("responseElements") or {},
        "error_code": detail.get("errorCode"),
        "error_message": detail.get("errorMessage"),
    }


def publish_sns_alert(
    subject: str,
    summary: str,
    details: dict[str, Any],
    *,
    sns_client: Any = None,
    topic_arn: str | None = None,
) -> str | None:
    """Publish a structured security notification to the configured SNS topic.

    Returns the SNS MessageId on success, or None if SNS_TOPIC_ARN is unset.
    """
    resolved_topic_arn = topic_arn or os.environ.get("SNS_TOPIC_ARN", "").strip()
    if not resolved_topic_arn:
        log_event("WARNING", "SNS_TOPIC_ARN is not configured; skipping notification", subject=subject)
        return None

    client = sns_client or boto3.client("sns")
    # SNS subjects are limited to 100 characters.
    safe_subject = subject[:100]
    body_lines = [
        summary,
        "",
        "--- Incident / Remediation Details ---",
        json.dumps(details, indent=2, default=str),
    ]
    message = "\n".join(body_lines)

    try:
        response = client.publish(
            TopicArn=resolved_topic_arn,
            Subject=safe_subject,
            Message=message,
        )
        message_id = response.get("MessageId")
        log_event("INFO", "Published SNS alert", topic_arn=resolved_topic_arn, message_id=message_id)
        return message_id
    except ClientError as exc:
        log_event(
            "ERROR",
            "Failed to publish SNS alert",
            topic_arn=resolved_topic_arn,
            error=str(exc),
        )
        raise
