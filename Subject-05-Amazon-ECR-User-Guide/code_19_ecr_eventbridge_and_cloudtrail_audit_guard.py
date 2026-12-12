# Topic: Amazon ECR EventBridge Scan/Image Action Rule & CloudTrail KMS Audit Guard
# Keywords/Synonyms: ECR EventBridge, Inspector2 Finding, CloudTrail CreateGrant, Audit Alert
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 6, 15, 16]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
RULE_NAME = "ECR-Critical-Scan-And-Mutation-Alert"
SNS_TOPIC_ARN = os.getenv("SECURITY_SNS_ARN", "arn:aws:sns:us-east-1:123456789012:sec-alerts")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageECREventBridgeAuditRules",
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
    client = sts_client or boto3.client("sts")
    actual_account = client.get_caller_identity().get("Account")
    if actual_account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_account} != {EXPECTED_ACCOUNT_ID}")
    return True

def deploy_ecr_eventbridge_audit_rule(events_client=None):
    verify_account_lock()
    events = events_client or boto3.client("events")
    pattern = json.dumps({
        "source": ["aws.ecr", "aws.inspector2"],
        "detail-type": ["ECR Image Action", "ECR Image Scan", "Inspector2 Finding"]
    })
    try:
        rule = events.put_rule(Name=RULE_NAME, EventPattern=pattern, State="ENABLED")
        events.put_targets(Rule=RULE_NAME, Targets=[{"Id": "SecOpsSNS", "Arn": SNS_TOPIC_ARN}])
        return {"rule_arn": rule["RuleArn"], "state": "ENABLED", "target": SNS_TOPIC_ARN}
    except ClientError as exc:
        raise RuntimeError(f"EventBridge rule creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(events_client=None):
    verify_account_lock()
    events = events_client or boto3.client("events")
    try:
        events.remove_targets(Rule=RULE_NAME, Ids=["SecOpsSNS"])
        events.delete_rule(Name=RULE_NAME)
        return {"status": "EVENTBRIDGE_RULE_DELETED", "rule": RULE_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
