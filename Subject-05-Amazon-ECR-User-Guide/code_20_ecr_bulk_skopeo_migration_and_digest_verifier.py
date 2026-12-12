# Topic: Third-Party Registry Bulk Migration & SHA-256 Digest Integrity Verifier
# Keywords/Synonyms: Bulk Migration, skopeo, SHA-256 Digest Verification, Third-Party Registry
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 2, 17, 20, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REPO_NAME = os.getenv("ECR_REPO_NAME", "base-images/python")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifyMigratedECRImageDigests",
            "Effect": "Allow",
            "Action": [
                "ecr:DescribeImages",
                "ecr:GetAuthorizationToken"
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

def verify_migrated_image_digest(image_tag, expected_sha256_digest, ecr_client=None):
    verify_account_lock()
    if not expected_sha256_digest.startswith("sha256:"):
        raise ValueError("DIGEST_FORMAT_ERROR: Expected canonical sha256: image digest")
    ecr = ecr_client or boto3.client("ecr")
    try:
        details = ecr.describe_images(repositoryName=REPO_NAME, imageIds=[{"imageTag": image_tag}])["imageDetails"]
        if not details:
            raise ValueError(f"IMAGE_NOT_FOUND: {REPO_NAME}:{image_tag} missing after migration")
        actual_digest = details[0]["imageDigest"]
        if actual_digest != expected_sha256_digest:
            raise ValueError(f"DIGEST_MISMATCH: Source {expected_sha256_digest} != ECR {actual_digest}")
        return {"repository": REPO_NAME, "tag": image_tag, "digest_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"Digest verification failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources():
    verify_account_lock()
    return {"status": "READ_ONLY_VERIFIER_NO_CLEANUP_NEEDED"}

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
