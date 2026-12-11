# Topic: ECS API Throttling EventBridge Monitor & CloudWatch Quota Alarm
# Keywords/Synonyms: ECS_OPERATION_THROTTLED, EventBridge, API Throttling, Service Quotas, CallCount
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [7]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MonitorECSThrottlingEvents",
            "Effect": "Allow",
            "Action": [
                "events:PutRule",
                "events:PutTargets",
                "events:RemoveTargets",
                "events:DeleteRule",
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms"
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

def deploy_throttling_detection_guard(rule_name, sns_topic_arn, events_client=None, cw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    events = events_client or boto3.client("events")
    cw = cw_client or boto3.client("cloudwatch")
    pattern = json.dumps({
        "source": ["aws.ecs"],
        "detail-type": ["ECS Service Action"],
        "detail": {"eventName": ["ECS_OPERATION_THROTTLED"]}
    })
    events.put_rule(Name=rule_name, EventPattern=pattern, State="ENABLED")
    events.put_targets(Rule=rule_name, Targets=[{"Id": "ThrottleAlertSNS", "Arn": sns_topic_arn}])
    alarm_name = f"{rule_name}-callcount-alarm"
    cw.put_metric_alarm(
        AlarmName=alarm_name,
        Namespace="AWS/Usage",
        MetricName="CallCount",
        Dimensions=[{"Name": "Service", "Value": "ECS"}, {"Name": "Type", "Value": "API"}],
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=2,
        Threshold=400.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[sns_topic_arn]
    )
    return {"rule": rule_name, "alarm": alarm_name, "status": "MONITORING"}

def cleanup_resources(rule_name, events_client=None, cw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    events = events_client or boto3.client("events")
    cw = cw_client or boto3.client("cloudwatch")
    cw.delete_alarms(AlarmNames=[f"{rule_name}-callcount-alarm"])
    try:
        events.remove_targets(Rule=rule_name, Ids=["ThrottleAlertSNS"])
        events.delete_rule(Name=rule_name)
        return {"deleted_rule": rule_name, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"deleted_rule": rule_name, "status": "ALREADY_ABSENT"}
        raise
