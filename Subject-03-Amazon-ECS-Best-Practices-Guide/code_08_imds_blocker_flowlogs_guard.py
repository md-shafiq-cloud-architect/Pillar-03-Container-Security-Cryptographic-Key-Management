# Topic: EC2 Container Metadata (IMDS) Blocker & VPC Flow Logs Enforcer
# Keywords/Synonyms: ECS_AWSVPC_BLOCK_IMDS, IMDSv2, VPC Flow Logs, Credential Theft Prevention
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [3, 8, 9]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceIMDSBlockAndFlowLogs",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeInstances",
                "ec2:ModifyInstanceMetadataOptions",
                "ec2:DescribeFlowLogs",
                "ec2:CreateFlowLogs",
                "ec2:DeleteFlowLogs"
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

def harden_host_imds_and_flow_logs(vpc_id, instance_id, log_group, role_arn, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    ec2.modify_instance_metadata_options(
        InstanceId=instance_id, HttpTokens="required", HttpPutResponseHopLimit=1
    )
    flows = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc_id]}]).get("FlowLogs", [])
    if not flows:
        created = ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogGroupName=log_group,
            DeliverLogsPermissionArn=role_arn
        )
        return {"instance_id": instance_id, "imdsv2": "REQUIRED", "flow_logs": created.get("FlowLogIds", [])}
    return {"instance_id": instance_id, "imdsv2": "REQUIRED", "flow_logs": [f["FlowLogId"] for f in flows]}

def cleanup_resources(flow_log_ids, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    try:
        if flow_log_ids:
            ec2.delete_flow_logs(FlowLogIds=flow_log_ids)
        return {"deleted_flow_logs": flow_log_ids, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFlowLogId.NotFound":
            return {"deleted_flow_logs": flow_log_ids, "status": "ALREADY_ABSENT"}
        raise
