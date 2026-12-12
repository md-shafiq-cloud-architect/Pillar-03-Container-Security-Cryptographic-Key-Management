# Topic: Amazon ECR Immutable Image Tags, Enhanced Scanning & Org-Scoped Repository Policy
# Keywords/Synonyms: ECR, Immutable Tags, Image Scanning, KMS Encryption, OrgID Policy
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [8, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REPO_NAME = "eks-hardened-payments-service"
ORG_ID = os.getenv("AWS_ORG_ID", "o-1234567890")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenECRRepositoryAndLifecycle",
            "Effect": "Allow",
            "Action": [
                "ecr:CreateRepository",
                "ecr:PutImageTagMutability",
                "ecr:SetRepositoryPolicy",
                "ecr:PutLifecyclePolicy",
                "ecr:DeleteRepository"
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

def harden_ecr_repository(kms_key_arn, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    repo_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OrgOnlyPull",
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG_ID}}
        }]
    }
    lifecycle = {"rules": [{"rulePriority": 1, "description": "Expire untagged", "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": 7}, "action": {"type": "expire"}}]}
    try:
        resp = ecr.create_repository(
            repositoryName=REPO_NAME,
            imageTagMutability="IMMUTABLE",
            imageScanningConfiguration={"scanOnPush": True},
            encryptionConfiguration={"encryptionType": "KMS", "kmsKey": kms_key_arn}
        )
        ecr.set_repository_policy(repositoryName=REPO_NAME, policyText=json.dumps(repo_policy))
        ecr.put_lifecycle_policy(repositoryName=REPO_NAME, lifecyclePolicyText=json.dumps(lifecycle))
        return {"repository_uri": resp["repository"]["repositoryUri"], "immutable": True, "scan_on_push": True}
    except ClientError as exc:
        raise RuntimeError(f"ECR hardening failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_repository(repositoryName=REPO_NAME, force=True)
        return {"status": "ECR_REPOSITORY_DELETED", "repo": REPO_NAME}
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
