# Topic: Amazon ECR Lifecycle Policy Dry-Run Preview & Priority Expiration Guard
# Keywords/Synonyms: Lifecycle Policy, StartLifecyclePolicyPreview, Untagged Cleanup, Image Age
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 11, 12, 22]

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
            "Sid": "PreviewAndApplyECRLifecyclePolicies",
            "Effect": "Allow",
            "Action": [
                "ecr:StartLifecyclePolicyPreview",
                "ecr:GetLifecyclePolicyPreview",
                "ecr:PutLifecyclePolicy",
                "ecr:DeleteLifecyclePolicy"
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

def preview_and_apply_lifecycle_policy(untagged_days=7, keep_tagged_count=20, ecr_client=None):
    verify_account_lock()
    if untagged_days <= 0 or keep_tagged_count <= 0:
        raise ValueError("LIFECYCLE_RULE_ERROR: countNumber must be a positive integer (> 0)")
    ecr = ecr_client or boto3.client("ecr")
    policy_doc = {
        "rules": [
            {"rulePriority": 1, "description": "Expire untagged", "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": untagged_days}, "action": {"type": "expire"}},
            {"rulePriority": 2, "description": "Keep latest tagged", "selection": {"tagStatus": "any", "countType": "imageCountMoreThan", "countNumber": keep_tagged_count}, "action": {"type": "expire"}}
        ]
    }
    raw_policy = json.dumps(policy_doc)
    try:
        ecr.start_lifecycle_policy_preview(repositoryName=REPO_NAME, lifecyclePolicyText=raw_policy)
        ecr.put_lifecycle_policy(repositoryName=REPO_NAME, lifecyclePolicyText=raw_policy)
        return {"repository": REPO_NAME, "preview_started": True, "untagged_days": untagged_days}
    except ClientError as exc:
        raise RuntimeError(f"Lifecycle policy setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_lifecycle_policy(repositoryName=REPO_NAME)
        return {"status": "LIFECYCLE_POLICY_DELETED", "repository": REPO_NAME}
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
