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
