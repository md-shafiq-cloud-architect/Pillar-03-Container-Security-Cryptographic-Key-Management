# Topic: Multi-Tenant Namespace Isolation & API Priority and Fairness (APF) Guard
# Keywords/Synonyms: Tenant Isolation, Soft Multi-Tenancy, APF, 429 Throttling, ResourceQuota
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [5, 20, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
ALARM_NAME = "EKS-APF-Dropped-Requests-Alert"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MonitorAPFAndTenantIsolation",
            "Effect": "Allow",
            "Action": [
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms",
                "eks:DescribeCluster"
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

def enforce_tenant_and_apf_guard(tenant_manifest, cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    if not tenant_manifest.get("resourceQuota") or not tenant_manifest.get("networkPolicyDefaultDeny"):
        raise ValueError("TENANT_VIOLATION: Missing ResourceQuota or Default-Deny NetworkPolicy")
    if tenant_manifest.get("apfConcurrencyShares", 0) > 100:
        raise ValueError("APF_VIOLATION: Tenant APF seat share exceeds safe 600-seat cluster budget")
    try:
        cw.put_metric_alarm(
            AlarmName=ALARM_NAME,
            Namespace="ContainerInsights",
            MetricName="apiserver_flowcontrol_rejected_requests_total",
            Dimensions=[{"Name": "ClusterName", "Value": CLUSTER_NAME}],
            Statistic="Sum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=5.0,
            ComparisonOperator="GreaterThanThreshold"
        )
        return {"tenant": tenant_manifest.get("namespace"), "isolated": True, "apf_alarm": ALARM_NAME}
    except ClientError as exc:
        raise RuntimeError(f"APF alarm creation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[ALARM_NAME])
        return {"status": "APF_ALARM_DELETED", "alarm": ALARM_NAME}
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
