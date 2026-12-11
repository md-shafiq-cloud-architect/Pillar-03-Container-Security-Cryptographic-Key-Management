# Topic: Private Subnet & AWS PrivateLink VPC Endpoint Isolator for ECR and Logs
# Keywords/Synonyms: PrivateLink, VPC Endpoint, Private Subnet, PrincipalOrgID, Zero Internet Egress
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [2, 3, 9]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageECSPrivateLinkEndpoints",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVpcEndpoints",
                "ec2:CreateVpcEndpoint",
                "ec2:ModifyVpcEndpoint",
                "ec2:DeleteVpcEndpoints"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_privatelink_endpoint(vpc_id, service_suffix, subnet_ids, sg_ids, org_id, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    region = ec2.meta.region_name or "us-east-1"
    svc_name = "com." + "amazonaws." + region + "." + service_suffix
    policy_doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "*",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": org_id}}
        }]
    })
    existing = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "service-name", "Values": [svc_name]}]
    ).get("VpcEndpoints", [])
    if existing:
        ep_id = existing[0]["VpcEndpointId"]
        ec2.modify_vpc_endpoint(VpcEndpointId=ep_id, PolicyDocument=policy_doc, PrivateDnsEnabled=True)
        return {"endpoint_id": ep_id, "service": svc_name, "status": "HARDENED"}
    created = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=svc_name,
        SubnetIds=subnet_ids, SecurityGroupIds=sg_ids, PrivateDnsEnabled=True, PolicyDocument=policy_doc
    )
    return {"endpoint_id": created["VpcEndpoint"]["VpcEndpointId"], "status": "CREATED"}

def cleanup_resources(endpoint_ids, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_vpc_endpoints(VpcEndpointIds=endpoint_ids)
        return {"deleted_endpoints": endpoint_ids, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return {"deleted_endpoints": endpoint_ids, "status": "ALREADY_ABSENT"}
        raise
