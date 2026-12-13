"""Structural validation tests for the CloudFormation template."""

from __future__ import annotations

from pathlib import Path

import yaml


class _CfnLoader(yaml.SafeLoader):
    """YAML loader that accepts CloudFormation intrinsic function tags (!Ref, !Sub, !GetAtt, etc.)."""


for tag in ("!Ref", "!Sub", "!GetAtt", "!Not", "!Equals"):
    _CfnLoader.add_constructor(tag, lambda loader, node: node.value)


def test_cloudformation_template_contains_required_resources() -> None:
    template_path = Path(__file__).resolve().parents[1] / "cloudformation" / "security-monitoring-stack.yaml"
    data = yaml.load(template_path.read_text(encoding="utf-8"), Loader=_CfnLoader)

    assert data["AWSTemplateFormatVersion"] == "2010-09-09"
    resources = data["Resources"]

    required_resources = {
        "SecurityAlertsTopic",
        "SimulatedSensitiveDataBucket",
        "SimulatedPermissiveSecurityGroup",
        "SecurityMonitoringTrail",
        "SuspiciousApiAlertFunction",
        "RemediateS3PublicAccessFunction",
        "RemediateOpenSecurityGroupFunction",
        "SuspiciousApiCallRule",
        "S3PublicExposureRule",
        "OpenSecurityGroupRule",
    }
    assert required_resources.issubset(resources.keys())
