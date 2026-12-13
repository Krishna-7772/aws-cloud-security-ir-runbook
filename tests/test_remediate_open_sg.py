"""Unit tests for Automated Playbook 2: Open Security Group remediation."""

from __future__ import annotations

from unittest.mock import MagicMock

from lambdas.remediate_open_sg.handler import lambda_handler


def _sg_event(group_id: str = "sg-0123456789abcdef0") -> dict:
    return {
        "account": "123456789012",
        "region": "us-east-1",
        "detail": {
            "eventName": "AuthorizeSecurityGroupIngress",
            "eventSource": "ec2.amazonaws.com",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/dev-user"},
            "requestParameters": {"groupId": group_id},
        },
    }


def test_revokes_open_ssh_and_preserves_https(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-0123456789abcdef0",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                ],
            }
        ]
    }
    mock_sns = MagicMock()

    result = lambda_handler(_sg_event(), None, ec2_client=mock_ec2, sns_client=mock_sns)

    assert result["remediated"] is True
    assert len(result["revokedRules"]) == 1
    revoked = result["revokedRules"][0]
    assert revoked["FromPort"] == 22
    assert revoked["IpRanges"] == [{"CidrIp": "0.0.0.0/0"}]
    mock_ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId="sg-0123456789abcdef0",
        IpPermissions=result["revokedRules"],
    )
    assert "[REMEDIATED]" in mock_sns.publish.call_args.kwargs["Subject"]


def test_revokes_all_traffic_ipv6_rule(monkeypatch) -> None:
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:alerts")
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-0123456789abcdef0",
                "IpPermissions": [
                    {
                        "IpProtocol": "-1",
                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                    }
                ],
            }
        ]
    }
    mock_sns = MagicMock()

    result = lambda_handler(_sg_event(), None, ec2_client=mock_ec2, sns_client=mock_sns)

    assert result["remediated"] is True
    assert result["revokedRules"] == [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]


def test_no_action_when_only_private_cidrs() -> None:
    mock_ec2 = MagicMock()
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-0123456789abcdef0",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    }
                ],
            }
        ]
    }

    result = lambda_handler(_sg_event(), None, ec2_client=mock_ec2)

    assert result["remediated"] is False
    mock_ec2.revoke_security_group_ingress.assert_not_called()
