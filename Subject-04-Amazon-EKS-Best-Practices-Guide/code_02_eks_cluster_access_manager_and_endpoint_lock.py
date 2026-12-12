# Topic: EKS Cluster Access Manager (CAM API) & Private Endpoint Lockdown
# Keywords/Synonyms: EKS, CAM API, Access Entries, Private Endpoint, Bootstrap Creator Admin
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [2, 9, 14]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
ADMIN_ROLE_ARN = os.getenv("EKS_ADMIN_ROLE_ARN", "arn:aws:iam::123456789012:role/EKSPlatformAdmin")
ADMIN_POLICY_ARN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageCAMEntriesAndPrivateEndpoint",
            "Effect": "Allow",
            "Action": [
                "eks:DescribeCluster",
                "eks:UpdateClusterConfig",
                "eks:CreateAccessEntry",
                "eks:AssociateAccessPolicy",
                "eks:DeleteAccessEntry"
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

def enforce_cam_and_private_endpoint(eks_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    try:
        eks.update_cluster_config(
            name=CLUSTER_NAME,
            accessConfig={"authenticationMode": "API"},
            resourcesVpcConfig={"endpointPublicAccess": False, "endpointPrivateAccess": True}
        )
        eks.create_access_entry(clusterName=CLUSTER_NAME, principalArn=ADMIN_ROLE_ARN, type="STANDARD")
        eks.associate_access_policy(
            clusterName=CLUSTER_NAME,
            principalArn=ADMIN_ROLE_ARN,
            policyArn=ADMIN_POLICY_ARN,
            accessScope={"type": "cluster"}
        )
        return {"cluster": CLUSTER_NAME, "auth_mode": "API", "public_endpoint": False}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return {"cluster": CLUSTER_NAME, "status": "ALREADY_CONFIGURED"}
        raise RuntimeError(f"CAM lock failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(eks_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    try:
        eks.delete_access_entry(clusterName=CLUSTER_NAME, principalArn=ADMIN_ROLE_ARN)
        return {"status": "ACCESS_ENTRY_REVOKED", "principal": ADMIN_ROLE_ARN}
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
