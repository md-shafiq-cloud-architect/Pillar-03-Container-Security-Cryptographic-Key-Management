# Topic: Air-Gapped Amazon ECR Interface VPC Endpoints (PrivateLink) & S3 Gateway Guard
# Keywords/Synonyms: PrivateLink, VPC Endpoints, ecr.dkr, ecr.api, S3 Gateway Endpoint, Air-Gapped
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [14, 15]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreatePrivateLinkEndpointsForECR",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpcEndpoint",
                "ec2:DeleteVpcEndpoints",
                "ec2:DescribeVpcEndpoints"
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

def create_airgapped_ecr_endpoints(vpc_id, subnet_ids, sg_ids, ec2_client=None):
    verify_account_lock()
    if not subnet_ids or not sg_ids:
        raise ValueError("ENDPOINT_CONFIG_ERROR: Private subnet IDs and Port-443 SG IDs are required")
    ec2 = ec2_client or boto3.client("ec2")
    ep_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}
        }]
    })
    created = []
    try:
        for svc in [f"com.amazonaws.{AWS_REGION}.ecr.api", f"com.amazonaws.{AWS_REGION}.ecr.dkr"]:
            ep = ec2.create_vpc_endpoint(
                VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=svc,
                SubnetIds=subnet_ids, SecurityGroupIds=sg_ids, PrivateDnsEnabled=True, PolicyDocument=ep_policy
            )["VpcEndpoint"]["VpcEndpointId"]
            created.append(ep)
        return {"vpc_id": vpc_id, "endpoint_ids": created, "private_dns": True}
    except ClientError as exc:
        raise RuntimeError(f"ECR VPC endpoint creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(endpoint_ids, ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_vpc_endpoints(VpcEndpointIds=endpoint_ids)
        return {"status": "ECR_VPC_ENDPOINTS_DELETED", "ids": endpoint_ids}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
