# Topic: CloudHSM Least-Privilege IAM Admin Group
# Keywords/Synonyms: CloudHSM, IAM, Group, Policy, Least-Privilege, CST
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 5, 143]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SERVICE_HOST = "cloudhsmv2." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMScopedControlPlane",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:CreateCluster",
                "cloudhsm:DescribeClusters",
                "cloudhsm:DescribeBackups",
                "cloudhsm:ModifyCluster",
                "cloudhsm:TagResource"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    identity = sts.get_caller_identity()
    account_id = identity.get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: expected {EXPECTED_ACCOUNT_ID}, got {account_id}")
    return account_id

def setup_cloudhsm_admin_group(group_name="CloudHSM-CST-Admins", policy_name="CloudHSMScopedAdminPolicy", iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    try:
        iam.get_group(GroupName=group_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam.create_group(GroupName=group_name)
        else:
            raise
    policy_arn = None
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):
        for pol in page.get("Policies", []):
            if pol["PolicyName"] == policy_name:
                policy_arn = pol["Arn"]
                break
    if not policy_arn:
        resp = iam.create_policy(PolicyName=policy_name, PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))
        policy_arn = resp["Policy"]["Arn"]
    iam.attach_group_policy(GroupName=group_name, PolicyArn=policy_arn)
    return {"group_name": group_name, "policy_arn": policy_arn, "endpoint": SERVICE_HOST}

def cleanup_resources(group_name="CloudHSM-CST-Admins", policy_arn=None, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    if policy_arn:
        try:
            iam.detach_group_policy(GroupName=group_name, PolicyArn=policy_arn)
            iam.delete_policy(PolicyArn=policy_arn)
        except ClientError:
            pass
    try:
        iam.delete_group(GroupName=group_name)
    except ClientError:
        pass
    return {"status": "cleaned", "group": group_name}

if __name__ == "__main__":
    print(setup_cloudhsm_admin_group())
