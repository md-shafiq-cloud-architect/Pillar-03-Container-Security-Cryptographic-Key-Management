# Topic: CloudHSM Cluster Security Group & Client SG Lockdown
# Keywords/Synonyms: Security Group, Ports 2223-2225, ENI, Client SG, Network Isolation
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [5, 7, 18, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HSM_PORT_START = 2223
HSM_PORT_END = 2225

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMSecurityGroupLockdown",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateSecurityGroup",
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupIngress",
                "ec2:DescribeSecurityGroups",
                "ec2:DeleteSecurityGroup"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {account_id}")
    return account_id

def configure_hsm_security_groups(vpc_id, cluster_sg_id, client_sg_name="CloudHSM-Client-SG", ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    existing = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": [client_sg_name]}]).get("SecurityGroups", [])
    if existing:
        client_sg_id = existing[0]["GroupId"]
    else:
        client_sg_id = ec2.create_security_group(GroupName=client_sg_name, Description="Authorized CloudHSM Client Instances", VpcId=vpc_id)["GroupId"]
    try:
        ec2.authorize_security_group_ingress(
            GroupId=cluster_sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": HSM_PORT_START,
                "ToPort": HSM_PORT_END,
                "UserIdGroupPairs": [{"GroupId": client_sg_id, "Description": "Allow HSM client traffic on 2223-2225"}]
            }]
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise
    return {"cluster_sg_id": cluster_sg_id, "client_sg_id": client_sg_id, "ports": f"{HSM_PORT_START}-{HSM_PORT_END}"}

def cleanup_resources(cluster_sg_id, client_sg_id, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    if cluster_sg_id and client_sg_id:
        try:
            ec2.revoke_security_group_ingress(
                GroupId=cluster_sg_id,
                IpPermissions=[{"IpProtocol": "tcp", "FromPort": HSM_PORT_START, "ToPort": HSM_PORT_END, "UserIdGroupPairs": [{"GroupId": client_sg_id}]}]
            )
            ec2.delete_security_group(GroupId=client_sg_id)
        except ClientError:
            pass
    return {"status": "cleaned", "client_sg_id": client_sg_id}

if __name__ == "__main__":
    print("Ready to lock down CloudHSM Security Groups on TCP 2223-2225")
