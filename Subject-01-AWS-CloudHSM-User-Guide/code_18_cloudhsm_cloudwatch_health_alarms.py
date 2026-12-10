# Topic: CloudHSM CloudWatch Hardware Health & Key Quota Alarms
# Keywords/Synonyms: CloudWatch, HsmUnhealthy, HsmTemperature, KeyCount, Monitoring
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [139, 140, 148]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLOUDWATCH_HOST = "monitoring." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMMetricsAlarmManagement",
            "Effect": "Allow",
            "Action": [
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms",
                "cloudwatch:DescribeAlarms"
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

def deploy_hsm_health_alarms(cluster_id, sns_topic_arn, cw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cw = cw_client or boto3.client("cloudwatch")
    alarm_name = f"CloudHSM-Unhealthy-{cluster_id}"
    cw.put_metric_alarm(
        AlarmName=alarm_name,
        Namespace="AWS/CloudHSM",
        MetricName="HsmUnhealthy",
        Dimensions=[{"Name": "ClusterId", "Value": cluster_id}],
        Statistic="Maximum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[sns_topic_arn],
        TreatMissingData="breaching"
    )
    return {"cluster_id": cluster_id, "alarm_name": alarm_name, "endpoint": CLOUDWATCH_HOST}

def cleanup_resources(cluster_id, cw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    cw = cw_client or boto3.client("cloudwatch")
    alarm_name = f"CloudHSM-Unhealthy-{cluster_id}"
    try:
        cw.delete_alarms(AlarmNames=[alarm_name])
    except ClientError:
        pass
    return {"status": "cleaned", "alarm_name": alarm_name}

if __name__ == "__main__":
    print("Ready to deploy CloudWatch HsmUnhealthy alarm")
