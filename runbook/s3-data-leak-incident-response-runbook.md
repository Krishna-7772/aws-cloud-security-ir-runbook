# Cloud Security Incident Response Runbook: S3 Bucket Data Leak

**Framework Alignment:** NIST SP 800-61 (Computer Security Incident Handling Guide)  
**Primary Incident Scenario:** Unauthorized S3 Bucket Public Exposure & Potential Data Exfiltration  
**Target Environment:** Simulated AWS Account (`security-monitoring-stack.yaml`)  
**Owner:** Cloud Security Engineering / SOC  

---

## 1. Incident Overview & NIST Lifecycle Mapping

This runbook provides standardized, repeatable procedures for responding to an S3 bucket exposure or data leak in AWS. It integrates **automated detection and remediation** (EventBridge + AWS Lambda + SNS) with **step-by-step manual intervention procedures** for complex or failed automation scenarios.

| NIST Phase | Objective | Automated Component | Manual / Analyst Responsibility |
| :--- | :--- | :--- | :--- |
| **Detection** | Identify suspicious API calls & misconfigurations | CloudTrail -> EventBridge -> `SuspiciousApiAlertFunction` -> SNS | Monitor SNS alerts, CloudWatch Logs, and GuardDuty findings |
| **Analysis** | Validate scope, actor, blast radius, and data sensitivity | Enriched JSON alert payload (actor ARN, source IP, resource) | Query CloudTrail/S3 access logs to determine if objects were read |
| **Containment** | Stop ongoing exposure and prevent further data loss | `RemediateS3PublicAccessFunction` (Playbook 1) & `RemediateOpenSecurityGroupFunction` (Playbook 2) | Apply explicit `Deny` bucket policy, revoke IAM sessions, isolate hosts |
| **Eradication** | Remove root cause and attacker persistence | N/A (requires identity & access validation) | Rotate compromised keys, remove rogue IAM policies/replication rules |
| **Recovery** | Restore normal operations safely | Re-enabled Block Public Access & private ACLs | Restore objects via S3 Versioning, verify legitimate app access |
| **Post-Incident** | Improve defenses and update runbook | CloudWatch metrics & Lambda execution logs | Conduct blameless post-mortem, tighten SCPs/IAM boundaries |

---

## 2. Detection Phase

### 2.1 Automated Detection Triggers
The CloudFormation stack (`cloudformation/security-monitoring-stack.yaml`) monitors CloudTrail management events in near real time via Amazon EventBridge (`SuspiciousApiCallRule`) and invokes `SuspiciousApiAlertFunction` on:
- **S3 Exposure:** `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutBucketPolicy`, `PutBucketAcl`
- **Data Protection:** `DeleteBucketEncryption`
- **Network Exposure:** `AuthorizeSecurityGroupIngress`
- **Defense Evasion:** `StopLogging`, `DeleteTrail`
- **Identity / Persistence:** `CreateAccessKey`, `AttachUserPolicy`

### 2.2 Severity Classification

| Severity | Criteria | Target Triage SLA |
| :--- | :--- | :--- |
| **CRITICAL** | `DeleteBucketPublicAccessBlock`, `StopLogging`, `DeleteTrail`, or confirmed unauthorized `GetObject` on sensitive data | Immediate (< 5 minutes) |
| **HIGH** | `PutBucketPolicy` / `PutBucketAcl` granting public access, `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` on sensitive ports, `AttachUserPolicy` | < 15 minutes |
| **MEDIUM** | `CreateAccessKey` or failed unauthorized API calls (`AccessDenied`) | < 1 hour |

---

## 3. Analysis Phase

When an SNS alert arrives from `SecurityAlertsTopic`, the on-call security engineer must validate the incident within the SLA:

1. **Inspect the Alert Payload:**
   - Check `actor_arn`, `source_ip`, `user_agent`, `event_time`, and `target_resource` in the SNS JSON body.
   - Verify whether `status` is `SUCCEEDED` or `FAILED`.
2. **Verify Change Authorization:**
   - Cross-reference `actor_arn` and `event_time` against approved CI/CD deployments or change tickets.
   - If authorized (e.g., planned Terraform/CloudFormation run in an approved sandbox), document as a benign positive and close.
3. **Determine Blast Radius & Data Exfiltration:**
   - **Check bucket classification:** Does `target_resource` contain PII, credentials, or regulated data?
   - **Audit CloudTrail Data Events / S3 Server Access Logs:**
     ```bash
     # Search recent CloudTrail events for the suspicious actor
     aws cloudtrail lookup-events \
       --lookup-attributes AttributeKey=Username,AttributeValue=<ACTOR_NAME> \
       --max-results 25
     ```
   - **Check for external `GetObject` / `ListObjects` calls:** Review S3 access logs or CloudTrail data events from `source_ip` or anonymous principals (`-` / `AllUsers`) during the exposure window (between the exposure event and Playbook 1 remediation).
4. **Check for Lateral Activity:**
   - Look for `CreateAccessKey`, `AssumeRole`, `PutBucketReplication`, or `AuthorizeSecurityGroupIngress` events by the same `actor_arn` or `source_ip`.

---

## 4. Containment Phase

### 4.1 Automated Containment (Playbooks 1 & 2)
- **Playbook 1 (`RemediateS3PublicAccessFunction`):** Automatically triggers on `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutBucketPolicy`, and `PutBucketAcl`. It:
  1. Re-applies all four S3 Block Public Access settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`).
  2. Resets any public bucket ACL (`AllUsers` / `AuthenticatedUsers`) to `private`.
  3. Strips `Allow` statements with `Principal: "*"` from the bucket policy (or deletes the policy if no safe statements remain).
  4. Publishes a `[REMEDIATED]` confirmation to SNS.
- **Playbook 2 (`RemediateOpenSecurityGroupFunction`):** Automatically triggers on `AuthorizeSecurityGroupIngress`. It inspects the Security Group and revokes `0.0.0.0/0` or `::/0` ingress rules exposing all traffic (`-1`) or sensitive ports (`22, 3389, 3306, 5432, 1433, 27017, 6379`).

### 4.2 Analyst Containment Verification
Confirm the SNS `[REMEDIATED]` message was received, then verify the bucket state directly:
```bash
aws s3api get-public-access-block --bucket <BUCKET_NAME>
aws s3api get-bucket-acl --bucket <BUCKET_NAME>
aws s3api get-bucket-policy --bucket <BUCKET_NAME>
```
If the actor's credentials are suspected compromised, **immediately revoke active IAM sessions** (see Manual Intervention Scenario B).

---

## 5. Eradication Phase

Once the exposure is contained, eliminate the attacker's foothold and root cause:

1. **Rotate Compromised Credentials:** Deactivate and delete compromised IAM access keys; force password/MFA reset for compromised IAM users.
2. **Remove Persistence Mechanisms:**
   - Inspect IAM user/role inline and attached policies for unauthorized permissions.
   - Check S3 bucket configuration for unauthorized **Cross-Region Replication (CRR)**, **Event Notifications**, or **Lifecycle Rules**:
     ```bash
     aws s3api get-bucket-replication --bucket <BUCKET_NAME>
     aws s3api get-bucket-notification-configuration --bucket <BUCKET_NAME>
     ```
3. **Invalidate Pre-Signed URLs:** If pre-signed URLs were generated by a compromised IAM principal, revoking or deleting that IAM user/role's credentials or rotating temporary STS credentials invalidates those URLs.

---

## 6. Recovery Phase

1. **Restore Bucket Security Baseline:**
   - Confirm S3 Block Public Access is enabled at both bucket and account levels.
   - Confirm default encryption (`SSE-S3` or `SSE-KMS`) is active:
     ```bash
     aws s3api get-bucket-encryption --bucket <BUCKET_NAME>
     ```
2. **Restore Tampered or Deleted Objects:**
   - Use S3 Versioning to list delete markers or overwritten object versions and restore the last known-good version:
     ```bash
     aws s3api list-object-versions --bucket <BUCKET_NAME> --prefix <KEY_PREFIX>
     ```
3. **Validate Application Health:** Coordinate with the application owner to verify legitimate workloads can read/write as expected using least-privilege IAM roles.
4. **Post-Incident Review:** Within 5 business days, document timeline, root cause, detection-to-containment latency, and preventive controls (e.g., AWS Organizations SCPs prohibiting `s3:DeleteBucketPublicAccessBlock`).

---

## 7. Manual Intervention Guidelines (When Automation Fails or Is Insufficient)

Use the following step-by-step procedures if an `[ACTION REQUIRED]` alert is received, if a Lambda playbook errors/throttles, or if the attack extends beyond automated misconfiguration rollback.

### Scenario A: Automated Remediation Lambda Fails or Throttles
**Symptoms:** SNS alert `[ACTION REQUIRED] S3 Auto-Remediation Failed`, Lambda CloudWatch errors, or no `[REMEDIATED]` alert within 60 seconds of exposure.

1. **Check Lambda Logs:**
   ```bash
   aws logs tail /aws/lambda/<STACK_NAME>-remediate-s3-public-access --since 15m
   ```
2. **Manually Enable S3 Block Public Access:**
   ```bash
   aws s3api put-public-access-block \
     --bucket <BUCKET_NAME> \
     --public-access-block-configuration \
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
   ```
3. **Manually Reset Bucket ACL & Inspect Policy:**
   ```bash
   aws s3api put-bucket-acl --bucket <BUCKET_NAME> --acl private
   aws s3api get-bucket-policy --bucket <BUCKET_NAME> --output text
   ```
   If an unauthorized policy exists, delete or replace it:
   ```bash
   aws s3api delete-bucket-policy --bucket <BUCKET_NAME>
   ```
4. **For Failed Security Group Remediation:**
   ```bash
   aws ec2 describe-security-groups --group-ids <GROUP_ID>
   aws ec2 revoke-security-group-ingress \
     --group-id <GROUP_ID> \
     --protocol tcp --port 22 --cidr 0.0.0.0/0
   ```

### Scenario B: Active Data Exfiltration via Compromised IAM Credentials
**Why Automation Is Insufficient:** Playbook 1 blocks *public* (`*`) access, but an attacker with valid stolen IAM keys can still call `s3:GetObject` privately.

1. **Disable Compromised Access Key Immediately:**
   ```bash
   aws iam update-access-key \
     --user-name <COMPROMISED_USER> \
     --access-key-id <ACCESS_KEY_ID> \
     --status Inactive
   ```
2. **Attach an Explicit Deny-All Policy (or Revoke Role Sessions):**
   - For an IAM User, attach `AWSDenyAll` or an inline deny policy.
   - For an IAM Role, revoke all active temporary sessions issued before the current timestamp:
     ```bash
     aws iam put-role-policy \
       --role-name <COMPROMISED_ROLE> \
       --policy-name EmergencyRevokeOldSessions \
       --policy-document '{
         "Version": "2012-10-17",
         "Statement": [{
           "Effect": "Deny",
           "Action": "*",
           "Resource": "*",
           "Condition": {
             "DateLessThan": {"aws:TokenIssueTime": "'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}
           }
         }]
       }'
     ```
3. **Quarantine the Bucket (Emergency Lockdown):** Apply a temporary bucket policy denying all principals except the Incident Response role (`IRRoleArn`).

### Scenario C: CloudTrail Tampering (`StopLogging` or `DeleteTrail`)
**Why Automation Is Insufficient:** Disabling CloudTrail blinds EventBridge rules and stops subsequent detection.

1. **Immediately Restart Logging:**
   ```bash
   aws cloudtrail start-logging --name <TRAIL_NAME>
   ```
2. **Verify Trail Integrity & Log File Validation:**
   ```bash
   aws cloudtrail get-trail-status --name <TRAIL_NAME>
   aws cloudtrail validate-logs --trail-arn <TRAIL_ARN> --start-time <ISO_START_TIME>
   ```
3. **Treat as High-Confidence Compromise:** Rotate credentials for the `actor_arn` that issued `StopLogging`/`DeleteTrail` and audit all API calls in the account from the past 24 hours.

### Scenario D: S3 Bucket Policy Lockout (Accidental `Deny *`)
**Why Automation Is Insufficient:** If an attacker (or misbehaving script) applies a policy with `Effect: Deny, Principal: *, Action: s3:*`, the remediation Lambda's `s3:PutBucketPolicy` call will fail with `AccessDenied`.

1. **Authenticate as the AWS Account Root User** (requires MFA and break-glass approval per organizational policy).
2. **Delete the Locking Bucket Policy** via the AWS Console or Root CLI session:
   ```bash
   aws s3api delete-bucket-policy --bucket <BUCKET_NAME>
   ```
3. **Re-apply Baseline Security Controls** (Block Public Access, encryption, and least-privilege bucket policy) and return Root credentials to the break-glass vault.
