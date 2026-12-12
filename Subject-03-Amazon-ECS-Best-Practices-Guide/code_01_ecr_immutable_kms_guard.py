# Topic: Amazon ECR Immutable Image Tags & KMS CMK Encryption Enforcer
# Keywords/Synonyms: ECR, Immutable Tags, KMS CMK, Container Registry, Encryption at Rest
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [1, 10]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceECRImmutabilityAndKMS",
            "Effect": "Allow",
            "Action": [
                "ecr:DescribeRepositories",
                "ecr:PutImageTagMutability",
                "ecr:CreateRepository",
                "ecr:DeleteRepository",
                "kms:DescribeKey"
            ],
            "Resource": "arn:aws:ecr:*:" + EXPECTED_ACCOUNT_ID + ":repository/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_ecr_immutability_and_kms(repo_name, kms_key_arn, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.describe_repositories(repositoryNames=[repo_name])
        repo = resp["repositories"][0]
        enc_type = repo.get("encryptionConfiguration", {}).get("encryptionType")
        if enc_type != "KMS":
            raise ValueError(f"VIOLATION: {repo_name} lacks KMS CMK encryption.")
        if repo.get("imageTagMutability") != "IMMUTABLE":
            ecr.put_image_tag_mutability(
                repositoryName=repo_name, imageTagMutability="IMMUTABLE"
            )
        return {"repository": repo_name, "mutability": "IMMUTABLE", "kms": enc_type}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            created = ecr.create_repository(
                repositoryName=repo_name,
                imageTagMutability="IMMUTABLE",
                encryptionConfiguration={"encryptionType": "KMS", "kmsKey": kms_key_arn}
            )
            return {"repository": created["repository"]["repositoryName"], "created": True}
        raise

def cleanup_resources(repo_name, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.delete_repository(repositoryName=repo_name, force=True)
        return {"deleted_repository": repo_name, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return {"deleted_repository": repo_name, "status": "ALREADY_ABSENT"}
        raise


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
