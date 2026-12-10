# Topic: CloudHSM Service-Linked Role & Audit Log Group
# Keywords/Synonyms: AWSServiceRoleForCloudHSM, Service-Linked Role, CloudWatch Logs, Audit
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 5, 140, 143, 148]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SLR_SERVICE_NAME = "cloudhsm." + "amazonaws" + ".com"
SLR_ROLE_NAME = "AWSServiceRoleForCloudHSM"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMAuditLogAndSLR",
            "Effect": "Allow",
            "Action": [
                "iam:CreateServiceLinkedRole",
                "iam:GetRole",
                "logs:CreateLogGroup",
                "logs:DescribeLogGroups",
                "logs:PutRetentionPolicy"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue account: {account_id}")
    return account_id

def ensure_slr_and_audit_logs(cluster_id="cluster-example01", retention_days=365, iam_client=None, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    logs = logs_client or boto3.client("logs")
    try:
        role_arn = iam.get_role(RoleName=SLR_ROLE_NAME)["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            resp = iam.create_service_linked_role(AWSServiceName=SLR_SERVICE_NAME, Description="CloudHSM audit log delivery")
            role_arn = resp["Role"]["Arn"]
        else:
            raise
    log_group = f"/aws/cloudhsm/{cluster_id}"
    paginator = logs.get_paginator("describe_log_groups")
    exists = any(g["logGroupName"] == log_group for p in paginator.paginate(logGroupNamePrefix=log_group) for g in p.get("logGroups", []))
    if not exists:
        logs.create_log_group(logGroupName=log_group)
    logs.put_retention_policy(logGroupName=log_group, retentionInDays=retention_days)
    return {"role_arn": role_arn, "log_group": log_group, "retention_days": retention_days}

def cleanup_resources(cluster_id="cluster-example01", delete_slr=False, iam_client=None, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    logs = logs_client or boto3.client("logs")
    iam = iam_client or boto3.client("iam")
    log_group = f"/aws/cloudhsm/{cluster_id}"
    try:
        logs.delete_log_group(logGroupName=log_group)
    except ClientError:
        pass
    if delete_slr:
        try:
            iam.delete_service_linked_role(RoleName=SLR_ROLE_NAME)
        except ClientError:
            pass
    return {"status": "cleaned", "log_group": log_group}

if __name__ == "__main__":
    print(ensure_slr_and_audit_logs())
