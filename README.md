# Cloud Security Incident Response Runbook & Automated Remediation

A simulated AWS Cloud Security Incident Response solution combining a **NIST SP 800-61–aligned Runbook**, an **AWS CloudFormation monitoring & remediation stack**, and **three Python 3.12 AWS Lambda functions** for real-time suspicious API alerting and automated misconfiguration remediation.

## Architecture

```mermaid
flowchart LR
    SimS3["Simulated Vulnerable S3 Bucket"] -->|API Calls| CT["AWS CloudTrail"]
    SimSG["Simulated Permissive SG"] -->|API Calls| CT
    CT -->|Management Events| EB["Amazon EventBridge"]
    EB -->|Suspicious API Rule| AlertFn["Lambda: alert_suspicious_api"]
    EB -->|S3 Exposure Rule| S3Fn["Lambda: remediate_s3_public_access"]
    EB -->|Open SG Rule| SgFn["Lambda: remediate_open_sg"]
    AlertFn -->|Publish Alert| SNS["SNS: SecurityAlertsTopic"]
    S3Fn -->|Block Public Access & Strip Policy/ACL| SimS3
    S3Fn -->|Remediation Report| SNS
    SgFn -->|Revoke 0.0.0.0/0 & ::/0 Rules| SimSG
    SgFn -->|Remediation Report| SNS
```

## Repository Structure

- [runbook/s3-data-leak-incident-response-runbook.md](runbook/s3-data-leak-incident-response-runbook.md) — NIST SP 800-61 incident response runbook covering Detection, Analysis, Containment, Eradication, Recovery, Post-Incident review, and step-by-step manual intervention procedures.
- [cloudformation/security-monitoring-stack.yaml](cloudformation/security-monitoring-stack.yaml) — CloudFormation template provisioning:
  - Simulated vulnerable S3 bucket (`SimulatedSensitiveDataBucket`) and optional permissive Security Group (`SimulatedPermissiveSecurityGroup`)
  - CloudTrail trail (`SecurityMonitoringTrail`) and encrypted log bucket
  - SNS topic (`SecurityAlertsTopic`) with optional email subscription
  - EventBridge rules, least-privilege IAM roles, and the three Lambda functions
- [lambdas/common/alerting.py](lambdas/common/alerting.py) — Shared CloudTrail event parser, structured JSON logger, and SNS alert publisher.
- [lambdas/alert_suspicious_api/handler.py](lambdas/alert_suspicious_api/handler.py) — Suspicious CloudTrail API call alerting Lambda.
- [lambdas/remediate_s3_public_access/handler.py](lambdas/remediate_s3_public_access/handler.py) — **Playbook 1:** Automatically restores S3 Block Public Access, resets public ACLs to `private`, and removes `Principal: "*"` policy statements.
- [lambdas/remediate_open_sg/handler.py](lambdas/remediate_open_sg/handler.py) — **Playbook 2:** Automatically revokes `0.0.0.0/0` and `::/0` ingress rules on sensitive ports (`22, 3389, 3306, 5432, 1433, 27017, 6379`) or all-traffic (`-1`) rules.
- [tests/](tests/) — Unit tests for all Lambda handlers and CloudFormation template validation.

## Packaging & Deployment (AWS)

1. Package each Lambda handler together with `lambdas/common/`:
   ```bash
   mkdir -p dist
   for fn in alert_suspicious_api remediate_s3_public_access remediate_open_sg; do
     rm -rf /tmp/pkg && mkdir -p /tmp/pkg
     cp -r lambdas/common /tmp/pkg/
     cp lambdas/$fn/handler.py /tmp/pkg/
     (cd /tmp/pkg && zip -r "$OLDPWD/dist/$fn.zip" .)
     aws s3 cp "dist/$fn.zip" "s3://<YOUR_CODE_BUCKET>/lambdas/$fn.zip"
   done
   ```
2. Deploy the CloudFormation stack:
   ```bash
   aws cloudformation deploy \
     --template-file cloudformation/security-monitoring-stack.yaml \
     --stack-name sec-ir-lab \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides \
       CodeS3Bucket=<YOUR_CODE_BUCKET> \
       AlertEmail=<YOUR_EMAIL>
   ```

## Running Tests Locally

```bash
python -m pytest -v
```
