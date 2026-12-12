# Topic: Amazon ECR Native Basic OS Scanning & Critical Vulnerability Gatekeeper
# Keywords/Synonyms: AWS Native Basic Scanning, DescribeImageScanFindings, Critical CVE, Vulnerability Gate
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [6, 7, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REPO_NAME = os.getenv("ECR_REPO_NAME", "prod/core-payment-api")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditECRScanFindingsAndTriggerScan",
            "Effect": "Allow",
            "Action": [
                "ecr:StartImageScan",
                "ecr:DescribeImageScanFindings",
                "ecr:PutRegistryScanningConfiguration"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def audit_image_scan_findings(image_tag, max_critical=0, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.describe_image_scan_findings(repositoryName=REPO_NAME, imageId={"imageTag": image_tag})
        status = resp["imageScanStatus"]["status"]
        if status == "SCAN_ELIGIBILITY_EXPIRED":
            raise ValueError("SCAN_EXPIRED: Image eligibility expired; re-push image to trigger native scan")
        counts = resp.get("imageScanFindings", {}).get("findingSeverityCounts", {})
        critical_count = counts.get("CRITICAL", 0)
        if critical_count > max_critical:
            raise ValueError(f"CVE_GATE_BLOCKED: Found {critical_count} CRITICAL vulnerabilities in {REPO_NAME}:{image_tag}")
        return {"repository": REPO_NAME, "tag": image_tag, "critical": critical_count, "passed": True}
    except ClientError as exc:
        raise RuntimeError(f"Scan findings audit failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.put_registry_scanning_configuration(scanType="BASIC", rules=[])
        return {"status": "BASIC_SCAN_BASELINE_CONFIRMED"}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
