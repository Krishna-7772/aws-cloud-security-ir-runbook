"""Automated Playbook 1: Remediate public S3 bucket exposure."""

from __future__ import annotations

import json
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

PUBLIC_ACCESS_BLOCK_CONFIG = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _is_public_principal(principal: Any) -> bool:
    """Return True if an IAM policy Principal grants access to everyone ('*')."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        return aws_principal == "*" or (isinstance(aws_principal, list) and "*" in aws_principal)
    return False


def _remediate_bucket_acl(s3_client: Any, bucket_name: str) -> bool:
    """Reset bucket ACL to private if any public group grant is present."""
    acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    has_public_grant = any(
        grant.get("Grantee", {}).get("URI") in PUBLIC_ACL_URIS
        for grant in acl.get("Grants", [])
    )
    if has_public_grant:
        s3_client.put_bucket_acl(Bucket=bucket_name, ACL="private")
        return True
    return False


def _remediate_public_policy(s3_client: Any, bucket_name: str) -> bool:
    """Remove statements with Principal '*' and Allow effect, or delete policy if none remain."""
    try:
        policy_resp = s3_client.get_bucket_policy(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            return False
        raise

    policy_doc = json.loads(policy_resp["Policy"])
    statements = policy_doc.get("Statement", [])
    safe_statements = [
        stmt
        for stmt in statements
        if not (stmt.get("Effect") == "Allow" and _is_public_principal(stmt.get("Principal")))
    ]

    if len(safe_statements) == len(statements):
        return False

    if safe_statements:
        policy_doc["Statement"] = safe_statements
        s3_client.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy_doc))
    else:
        s3_client.delete_bucket_policy(Bucket=bucket_name)
    return True


def lambda_handler(
    event: dict[str, Any],
    _context: Any,
    s3_client: Any = None,
    sns_client: Any = None,
) -> dict[str, Any]:
    """Restore S3 Block Public Access and strip public ACLs/policies on exposed buckets."""
    ctx = extract_cloudtrail_context(event)
    params = ctx.get("request_parameters") or {}
    bucket_name = params.get("bucketName") or event.get("bucketName")

    if not bucket_name:
        log_event("WARNING", "No bucketName found in event; skipping remediation", event=event)
        return {"statusCode": 400, "remediated": False, "reason": "Missing bucketName"}

    # Optional allowlist of protected/monitored buckets or exclusion prefix.
    excluded_prefix = os.environ.get("EXCLUDED_BUCKET_PREFIX", "")
    if excluded_prefix and bucket_name.startswith(excluded_prefix):
        log_event("INFO", "Bucket excluded from auto-remediation", bucket_name=bucket_name)
        return {"statusCode": 200, "remediated": False, "bucketName": bucket_name, "reason": "Excluded"}

    s3 = s3_client or boto3.client("s3")
    actions_taken: list[str] = []

    try:
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration=PUBLIC_ACCESS_BLOCK_CONFIG,
        )
        actions_taken.append("Enabled all S3 Block Public Access controls")

        if _remediate_bucket_acl(s3, bucket_name):
            actions_taken.append("Reset public bucket ACL to private")

        if _remediate_public_policy(s3, bucket_name):
            actions_taken.append("Removed public Principal '*' statements from bucket policy")

    except ClientError as exc:
        log_event("ERROR", "S3 auto-remediation failed", bucket_name=bucket_name, error=str(exc))
        publish_sns_alert(
            subject=f"[ACTION REQUIRED] S3 Auto-Remediation Failed: {bucket_name}",
            summary=(
                f"Automated remediation failed for S3 bucket '{bucket_name}'.\n"
                f"Follow manual intervention guidelines in the runbook immediately.\n"
                f"Error: {exc}"
            ),
            details={"bucket_name": bucket_name, "cloudtrail_context": ctx, "error": str(exc)},
            sns_client=sns_client,
        )
        raise

    log_event("INFO", "Completed S3 public exposure remediation", bucket_name=bucket_name, actions=actions_taken)
    publish_sns_alert(
        subject=f"[REMEDIATED] Public S3 Exposure Blocked: {bucket_name}",
        summary=(
            f"Automated Playbook 1 remediated potential public exposure on S3 bucket '{bucket_name}'.\n"
            f"Triggered by: {ctx['event_name']} ({ctx['actor_arn']})\n"
            f"Actions Taken:\n- " + "\n- ".join(actions_taken)
        ),
        details={
            "bucket_name": bucket_name,
            "actions_taken": actions_taken,
            "cloudtrail_context": ctx,
        },
        sns_client=sns_client,
    )

    return {
        "statusCode": 200,
        "remediated": True,
        "bucketName": bucket_name,
        "actionsTaken": actions_taken,
    }
