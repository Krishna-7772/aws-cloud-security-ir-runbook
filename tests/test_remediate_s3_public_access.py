"""Unit tests for Automated Playbook 1: S3 public access remediation."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from lambdas.remediate_s3_public_access.handler import (
    PUBLIC_ACCESS_BLOCK_CONFIG,
    ClientError,
    lambda_handler,
)


def _s3_event(bucket_name: str = "sim-sensitive-bucket") -> dict:
    return {
        "account": "123456789012",
        "region": "us-east-1",
        "detail": {
            "eventName": "DeleteBucketPublicAccessBlock",
            "eventSource": "s3.amazonaws.com",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/attacker"},
            "requestParameters": {"bucketName": bucket_name},
        },
    }


def _no_such_policy_error() -> ClientError:
    return ClientError(
        {"Error": {"Code": "NoSuchBucketPolicy", "Message": "The bucket policy does not exist"}},
        "GetBucketPolicy",
    )


def test_remediates_public_acl_and_policy(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_s3 = MagicMock()
    mock_s3.get_bucket_acl.return_value = {
        "Grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]
    }
    mock_s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
                ],
            }
        )
    }
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-s3-1"}

    result = lambda_handler(_s3_event(), None, s3_client=mock_s3, sns_client=mock_sns)

    assert result["remediated"] is True
    assert len(result["actionsTaken"]) == 3
    mock_s3.put_public_access_block.assert_called_once_with(
        Bucket="sim-sensitive-bucket",
        PublicAccessBlockConfiguration=PUBLIC_ACCESS_BLOCK_CONFIG,
    )
    mock_s3.put_bucket_acl.assert_called_once_with(Bucket="sim-sensitive-bucket", ACL="private")
    mock_s3.delete_bucket_policy.assert_called_once_with(Bucket="sim-sensitive-bucket")
    assert "[REMEDIATED]" in mock_sns.publish.call_args.kwargs["Subject"]


def test_preserves_safe_policy_statements(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_s3 = MagicMock()
    mock_s3.get_bucket_acl.return_value = {"Grants": []}
    mock_s3.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"},
                    {
                        "Sid": "AppRoleRead",
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    },
                ],
            }
        )
    }
    mock_sns = MagicMock()

    result = lambda_handler(_s3_event(), None, s3_client=mock_s3, sns_client=mock_sns)

    assert result["remediated"] is True
    mock_s3.delete_bucket_policy.assert_not_called()
    written_policy = json.loads(mock_s3.put_bucket_policy.call_args.kwargs["Policy"])
    assert len(written_policy["Statement"]) == 1
    assert written_policy["Statement"][0]["Sid"] == "AppRoleRead"


def test_skips_excluded_bucket_prefix(monkeypatch) -> None:
    monkeypatch.setenv("EXCLUDED_BUCKET_PREFIX", "sec-ir-cloudtrail-logs-")
    mock_s3 = MagicMock()

    result = lambda_handler(_s3_event("sec-ir-cloudtrail-logs-123"), None, s3_client=mock_s3)

    assert result["remediated"] is False
    assert result["reason"] == "Excluded"
    mock_s3.put_public_access_block.assert_not_called()


def test_handles_no_bucket_policy_gracefully(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_s3 = MagicMock()
    mock_s3.get_bucket_acl.return_value = {"Grants": []}
    mock_s3.get_bucket_policy.side_effect = _no_such_policy_error()
    mock_sns = MagicMock()

    result = lambda_handler(_s3_event(), None, s3_client=mock_s3, sns_client=mock_sns)

    assert result["remediated"] is True
    assert result["actionsTaken"] == ["Enabled all S3 Block Public Access controls"]


def test_publishes_failure_alert_on_client_error(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_s3 = MagicMock()
    mock_s3.put_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Explicit deny"}},
        "PutPublicAccessBlock",
    )
    mock_sns = MagicMock()

    with pytest.raises(ClientError):
        lambda_handler(_s3_event(), None, s3_client=mock_s3, sns_client=mock_sns)

    assert "[ACTION REQUIRED]" in mock_sns.publish.call_args.kwargs["Subject"]
