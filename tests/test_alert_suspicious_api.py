"""Unit tests for the suspicious API alerting Lambda."""

from __future__ import annotations

from unittest.mock import MagicMock

from lambdas.alert_suspicious_api.handler import lambda_handler


def _sample_event(event_name: str = "DeleteBucketPublicAccessBlock", error_code: str | None = None) -> dict:
    detail = {
        "eventTime": "2026-12-14T00:00:00Z",
        "eventName": event_name,
        "eventSource": "s3.amazonaws.com",
        "eventID": "evt-12345",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.42",
        "userAgent": "aws-cli/2.15.0",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/dev-user",
        },
        "requestParameters": {"bucketName": "sim-sensitive-bucket"},
    }
    if error_code:
        detail["errorCode"] = error_code
    return {
        "account": "123456789012",
        "region": "us-east-1",
        "detail": detail,
    }


def test_alert_critical_s3_event(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-001"}

    result = lambda_handler(_sample_event("DeleteBucketPublicAccessBlock"), None, sns_client=mock_sns)

    assert result["statusCode"] == 200
    assert result["severity"] == "CRITICAL"
    assert result["targetResource"] == "sim-sensitive-bucket"
    assert result["snsMessageId"] == "msg-001"
    mock_sns.publish.assert_called_once()
    call_kwargs = mock_sns.publish.call_args.kwargs
    assert "[CRITICAL]" in call_kwargs["Subject"]
    assert "SUCCEEDED" in call_kwargs["Subject"]


def test_alert_failed_api_call_marks_failed(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_sns = MagicMock()
    mock_sns.publish.return_value = {"MessageId": "msg-002"}

    result = lambda_handler(_sample_event("StopLogging", error_code="AccessDenied"), None, sns_client=mock_sns)

    assert result["severity"] == "CRITICAL"
    call_kwargs = mock_sns.publish.call_args.kwargs
    assert "(FAILED)" in call_kwargs["Subject"]
