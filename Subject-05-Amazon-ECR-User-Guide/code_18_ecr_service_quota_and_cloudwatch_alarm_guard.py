# Topic: Amazon ECR Service Quotas (1,000 Tags/Image) & 80% API Throttling CloudWatch Alarm
# Keywords/Synonyms: ECR Service Quotas, 1000 Tags Per Image, HTTP 429, ThrottleException, CloudWatch Alarm
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [15, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALARM_NAME = "ECR-API-CallCount-80Pct-Quota-Alert"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MonitorECRServiceQuotasAndUsageAlarms",
            "Effect": "Allow",
            "Action": [
                "servicequotas:GetServiceQuota",
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms"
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

def enforce_ecr_quota_and_alarm(tag_count, sq_client=None, cw_client=None):
    verify_account_lock()
    if tag_count > 1000:
        raise ValueError(f"ECR_TAG_QUOTA_EXCEEDED: {tag_count} tags exceeds the 1,000 tags-per-image limit")
    sq = sq_client or boto3.client("servicequotas")
    cw = cw_client or boto3.client("cloudwatch")
    try:
        quota = sq.get_service_quota(ServiceCode="ecr", QuotaCode="L-18348215")["Quota"]["Value"]
        cw.put_metric_alarm(
            AlarmName=ALARM_NAME,
            Namespace="AWS/Usage",
            MetricName="CallCount",
            Dimensions=[{"Name": "Service", "Value": "ECR"}, {"Name": "Type", "Value": "API"}],
            Statistic="Sum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=float(quota * 0.80),
            ComparisonOperator="GreaterThanThreshold"
        )
        return {"max_repos_quota": quota, "tag_count_valid": True, "alarm": ALARM_NAME}
    except ClientError as exc:
        raise RuntimeError(f"ECR quota/alarm setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[ALARM_NAME])
        return {"status": "ECR_QUOTA_ALARM_DELETED", "alarm": ALARM_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
