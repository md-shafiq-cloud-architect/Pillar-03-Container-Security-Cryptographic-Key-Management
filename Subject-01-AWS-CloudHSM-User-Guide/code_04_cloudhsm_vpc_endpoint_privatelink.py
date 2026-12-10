# Topic: CloudHSM PrivateLink Interface VPC Endpoint
# Keywords/Synonyms: PrivateLink, Interface Endpoint, cloudhsmv2, PrivateDNS, Zero-Internet
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [18, 52, 144]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMEndpointGovernance",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpcEndpoint",
                "ec2:DescribeVpcEndpoints",
                "ec2:DeleteVpcEndpoints"
            ],
            "Resource": "*"
        }
    ]
}

ENDPOINT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowAccountCloudHSMv2Only",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
            "Action": "cloudhsm:*",
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {account_id}")
    return account_id

def create_cloudhsm_interface_endpoint(vpc_id, subnet_ids, security_group_ids, region="us-east-1", ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    service_name = "com.amazonaws." + region + ".cloudhsmv2"
    existing = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "service-name", "Values": [service_name]}]).get("VpcEndpoints", [])
    if existing:
        return {"vpc_endpoint_id": existing[0]["VpcEndpointId"], "service_name": service_name}
    resp = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service_name,
        SubnetIds=subnet_ids,
        SecurityGroupIds=security_group_ids,
        PrivateDnsEnabled=True,
        PolicyDocument=json.dumps(ENDPOINT_POLICY)
    )
    return {"vpc_endpoint_id": resp["VpcEndpoint"]["VpcEndpointId"], "service_name": service_name}

def cleanup_resources(vpc_endpoint_id, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    if vpc_endpoint_id:
        try:
            ec2.delete_vpc_endpoints(VpcEndpointIds=[vpc_endpoint_id])
        except ClientError:
            pass
    return {"status": "cleaned", "vpc_endpoint_id": vpc_endpoint_id}

if __name__ == "__main__":
    print("Ready to deploy PrivateLink Interface VPC Endpoint for cloudhsmv2")
