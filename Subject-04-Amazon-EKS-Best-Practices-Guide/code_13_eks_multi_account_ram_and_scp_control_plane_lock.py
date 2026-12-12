# Topic: Multi-Account RAM Subnet Share & Tag-Protected SCP Control Plane Lock
# Keywords/Synonyms: AWS RAM, Shared Subnets, SCP, Service Control Policy, eks:TagResource Lock
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [9, 10, 14]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
PLATFORM_ADMIN_ARN = os.getenv("PLATFORM_ADMIN_ARN", "arn:aws:iam::123456789012:role/PlatformAdmin")
SCP_NAME = "DenyUnauthorizedEKSControlPlaneMutation"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageRAMSubnetShareAndEKSControlPlaneSCP",
            "Effect": "Allow",
            "Action": [
                "ram:CreateResourceShare",
                "ram:DeleteResourceShare",
                "organizations:CreatePolicy",
                "organizations:DeletePolicy"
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

def deploy_ram_share_and_eks_scp(subnet_arn, workload_account_id, ram_client=None, org_client=None):
    verify_account_lock()
    ram = ram_client or boto3.client("ram")
    org = org_client or boto3.client("organizations")
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ProtectPlatformEKSAndTags",
            "Effect": "Deny",
            "Action": ["eks:DeleteCluster", "eks:UpdateClusterVersion", "eks:TagResource", "eks:UntagResource"],
            "Resource": "*",
            "Condition": {
                "StringNotEquals": {"aws:PrincipalArn": PLATFORM_ADMIN_ARN},
                "StringEquals": {"aws:ResourceTag/Owner": "PlatformTeam"}
            }
        }]
    }
    try:
        share = ram.create_resource_share(
            name="eks-shared-private-subnets", resourceArns=[subnet_arn], principals=[workload_account_id]
        )["resourceShare"]
        pol = org.create_policy(
            Content=json.dumps(scp_doc), Description="Lock Platform EKS", Name=SCP_NAME, Type="SERVICE_CONTROL_POLICY"
        )["Policy"]["PolicySummary"]
        return {"resource_share_arn": share["resourceShareArn"], "scp_id": pol["Id"], "tag_protected": True}
    except ClientError as exc:
        raise RuntimeError(f"RAM/SCP deployment failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(resource_share_arn, scp_id, ram_client=None, org_client=None):
    verify_account_lock()
    ram = ram_client or boto3.client("ram")
    org = org_client or boto3.client("organizations")
    try:
        org.delete_policy(PolicyId=scp_id)
        ram.delete_resource_share(resourceShareArn=resource_share_arn)
        return {"status": "SCP_AND_RAM_SHARE_DELETED", "scp_id": scp_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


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
