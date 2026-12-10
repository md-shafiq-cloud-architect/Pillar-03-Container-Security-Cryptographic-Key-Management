# Topic: CloudTrail Destructive CloudHSM API Event Detector
# Keywords/Synonyms: CloudTrail, DeleteCluster, DeleteBackup, DeleteHsm, EventBridge, SIEM
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [141, 143, 148]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CRITICAL_EVENTS = ["DeleteCluster", "DeleteHsm", "DeleteBackup", "ModifyBackupAttributes"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMDestructiveEventGuard",
            "Effect": "Allow",
            "Action": [
                "events:PutRule",
                "events:PutTargets",
                "events:RemoveTargets",
                "events:DeleteRule"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {account_id}")
    return account_id

def deploy_destructive_api_detector(sns_topic_arn, rule_name="CloudHSM-Destructive-API-Alert", events_client=None, sts_client=None):
    verify_account_lock(sts_client)
    events = events_client or boto3.client("events")
    pattern = {
        "source": ["aws.cloudhsm"],
        "detail-type": ["AWS API Call via CloudTrail"],
        "detail": {"eventSource": ["cloudhsm." + "amazonaws" + ".com"], "eventName": CRITICAL_EVENTS}
    }
    rule_arn = events.put_rule(Name=rule_name, EventPattern=json.dumps(pattern), State="ENABLED")["RuleArn"]
    events.put_targets(Rule=rule_name, Targets=[{"Id": "SecurityOpsSNS", "Arn": sns_topic_arn}])
    return {"rule_name": rule_name, "rule_arn": rule_arn, "monitored_events": CRITICAL_EVENTS}

def cleanup_resources(rule_name="CloudHSM-Destructive-API-Alert", events_client=None, sts_client=None):
    verify_account_lock(sts_client)
    events = events_client or boto3.client("events")
    try:
        events.remove_targets(Rule=rule_name, Ids=["SecurityOpsSNS"])
        events.delete_rule(Name=rule_name)
    except ClientError:
        pass
    return {"status": "cleaned", "rule_name": rule_name}

if __name__ == "__main__":
    print("Ready to deploy CloudTrail destructive CloudHSM API detector")
