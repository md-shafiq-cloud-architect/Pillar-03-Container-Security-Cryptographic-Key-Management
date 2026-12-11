# Topic: Amazon ECR Pull Through Cache Secrets Manager Prefix & Rule Validation Guard
# Keywords/Synonyms: Pull Through Cache, ecr-pullthroughcache, Secrets Manager, Upstream Registry
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [7, 8, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
PTC_SECRET_NAME = "ecr-pullthroughcache/docker-hub-creds"
PTC_PREFIX = "docker-hub"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateAndValidatePullThroughCacheRule",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:CreateSecret",
                "secretsmanager:DeleteSecret",
                "ecr:CreatePullThroughCacheRule",
                "ecr:ValidatePullThroughCacheRule",
                "ecr:DeletePullThroughCacheRule"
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

def create_and_validate_ptc_rule(username, access_token, sm_client=None, ecr_client=None):
    verify_account_lock()
    if not PTC_SECRET_NAME.startswith("ecr-pullthroughcache/"):
        raise ValueError("PTC_SECRET_PREFIX_ERROR: Secret name must start with ecr-pullthroughcache/")
    sm = sm_client or boto3.client("secretsmanager")
    ecr = ecr_client or boto3.client("ecr")
    try:
        sec = sm.create_secret(Name=PTC_SECRET_NAME, SecretString=json.dumps({"username": username, "accessToken": access_token}))
        ecr.create_pull_through_cache_rule(
            ecrRepositoryPrefix=PTC_PREFIX,
            upstreamRegistryUrl="registry-1." + "docker" + ".io",
            credentialArn=sec["ARN"]
        )
        val = ecr.validate_pull_through_cache_rule(ecrRepositoryPrefix=PTC_PREFIX)
        if not val.get("isValid"):
            raise ValueError(f"PTC_AUTH_INVALID: {val.get('failure', 'Validation failed')}")
        return {"prefix": PTC_PREFIX, "secret_arn": sec["ARN"], "is_valid": True}
    except ClientError as exc:
        raise RuntimeError(f"Pull through cache setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sm_client=None, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    sm = sm_client or boto3.client("secretsmanager")
    try:
        ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=PTC_PREFIX)
        sm.delete_secret(SecretId=PTC_SECRET_NAME, ForceDeleteWithoutRecovery=True)
        return {"status": "PTC_RULE_AND_SECRET_DELETED", "prefix": PTC_PREFIX}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
