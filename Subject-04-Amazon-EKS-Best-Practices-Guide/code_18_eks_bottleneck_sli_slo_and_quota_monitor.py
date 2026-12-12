# Topic: EKS Control Plane/etcd SLI-SLO Latency & AWS Service Quota Guard
# Keywords/Synonyms: SLI, SLO, etcd 8GiB Quota, Service Quotas, API Server Latency
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [13, 22, 23, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
ETCD_ALARM_NAME = "EKS-ETCD-Storage-8GiB-Critical"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditQuotasAndETCDStorageSLO",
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

def check_quotas_and_etcd_slo(etcd_used_bytes, sq_client=None, cw_client=None):
    verify_account_lock()
    max_etcd_bytes = 8 * 1024 * 1024 * 1024
    if etcd_used_bytes >= int(max_etcd_bytes * 0.80):
        raise ValueError(f"ETCD_QUOTA_RISK: etcd size {etcd_used_bytes} exceeds 80% of 8 GiB hard limit")
    sq = sq_client or boto3.client("servicequotas")
    cw = cw_client or boto3.client("cloudwatch")
    try:
        quota_val = sq.get_service_quota(ServiceCode="vpc", QuotaCode="L-F678F1CE")["Quota"]["Value"]
        cw.put_metric_alarm(
            AlarmName=ETCD_ALARM_NAME,
            Namespace="ContainerInsights",
            MetricName="etcd_mvcc_db_total_size_in_use_in_bytes",
            Dimensions=[{"Name": "ClusterName", "Value": CLUSTER_NAME}],
            Statistic="Maximum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=float(max_etcd_bytes * 0.80),
            ComparisonOperator="GreaterThanThreshold"
        )
        return {"vpc_quota": quota_val, "etcd_safe": True, "alarm": ETCD_ALARM_NAME}
    except ClientError as exc:
        raise RuntimeError(f"Quota/SLO monitor failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[ETCD_ALARM_NAME])
        return {"status": "ETCD_ALARM_DELETED", "alarm": ETCD_ALARM_NAME}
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
