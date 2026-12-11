# Topic: Amazon ECR Managed Signing Configuration & AWS Signer Profile Guard
# Keywords/Synonyms: ECR Managed Signing, AWS Signer, Notation, OCI Signature, Supply Chain Integrity
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 6, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SIGNING_PROFILE_NAME = "ecr_prod_notation_signer_v1"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureECRManagedSigningAndSignerProfile",
            "Effect": "Allow",
            "Action": [
                "signer:PutSigningProfile",
                "signer:CancelSigningProfile",
                "signer:SignPayload",
                "ecr:PutSigningConfiguration",
                "ecr:DeleteSigningConfiguration"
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

def enable_ecr_managed_signing(repo_filter="prod/*", signer_client=None, ecr_client=None):
    verify_account_lock()
    if not repo_filter:
        raise ValueError("SIGNING_RULE_ERROR: Repository filter pattern cannot be empty")
    signer = signer_client or boto3.client("signer")
    ecr = ecr_client or boto3.client("ecr")
    try:
        prof = signer.put_signing_profile(
            profileName=SIGNING_PROFILE_NAME,
            platformId="Notation-OCI-SHA384-ECDSA"
        )
        rule = [{"signingProfileArn": prof["arn"], "repositoryFilters": [{"filter": repo_filter, "filterType": "WILDCARD_MATCH"}]}]
        ecr.put_signing_configuration(signingConfiguration={"rules": rule})
        return {"signing_profile_arn": prof["arn"], "filter": repo_filter, "managed_signing": True}
    except ClientError as exc:
        raise RuntimeError(f"ECR managed signing setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(signer_client=None, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    signer = signer_client or boto3.client("signer")
    try:
        ecr.delete_signing_configuration()
        signer.cancel_signing_profile(profileName=SIGNING_PROFILE_NAME)
        return {"status": "MANAGED_SIGNING_REMOVED", "profile": SIGNING_PROFILE_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
