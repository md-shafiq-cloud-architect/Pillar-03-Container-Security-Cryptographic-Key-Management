# Topic: Dedicated CloudHSM VPC & Multi-AZ Private Subnets
# Keywords/Synonyms: VPC, Private Subnets, Multi-AZ, Network Isolation, CIDR
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 5, 18, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
VPC_ENDPOINT_DOMAIN = "ec2." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMDedicatedVPCIsolation",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpc",
                "ec2:DescribeVpcs",
                "ec2:CreateSubnet",
                "ec2:DescribeSubnets",
                "ec2:CreateTags"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account: {account_id}")
    return account_id

def provision_cloudhsm_vpc(cidr_block="10.40.0.0/16", subnet_cidrs=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    subnet_cidrs = subnet_cidrs or ["10.40.1.0/24", "10.40.2.0/24", "10.40.3.0/24"]
    existing = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": ["CloudHSM-Vault-VPC"]}]).get("Vpcs", [])
    if existing:
        vpc_id = existing[0]["VpcId"]
    else:
        vpc_id = ec2.create_vpc(CidrBlock=cidr_block)["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": "CloudHSM-Vault-VPC"}])
    azs = [z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    subnet_ids = []
    for idx, sub_cidr in enumerate(subnet_cidrs):
        az = azs[idx % len(azs)]
        sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock=sub_cidr, AvailabilityZone=az)["Subnet"]
        ec2.modify_subnet_attribute(SubnetId=sub["SubnetId"], MapPublicIpOnLaunch={"Value": False})
        subnet_ids.append(sub["SubnetId"])
    return {"vpc_id": vpc_id, "private_subnets": subnet_ids, "service": VPC_ENDPOINT_DOMAIN}

def cleanup_resources(vpc_id=None, subnet_ids=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    for sid in (subnet_ids or []):
        try:
            ec2.delete_subnet(SubnetId=sid)
        except ClientError:
            pass
    if vpc_id:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
        except ClientError:
            pass
    return {"status": "cleaned", "vpc_id": vpc_id}

if __name__ == "__main__":
    print(provision_cloudhsm_vpc())
