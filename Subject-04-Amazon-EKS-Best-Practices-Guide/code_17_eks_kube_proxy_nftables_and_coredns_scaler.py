# Topic: EKS kube-proxy nftables Mode (v1.33+ GA) & CoreDNS Throttling Guard
# Keywords/Synonyms: kube-proxy, nftables, CoreDNS, NodeLocal DNSCache, DNS Throttling
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [13, 14, 19, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
DNS_ALARM_NAME = "EKS-CoreDNS-LinkLocal-Throttling"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureNftablesKubeProxyAndDNSAlarms",
            "Effect": "Allow",
            "Action": [
                "eks:UpdateAddon",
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

def enforce_nftables_and_coredns_guard(eks_client=None, cw_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    cw = cw_client or boto3.client("cloudwatch")
    proxy_conf = json.dumps({"mode": "nftables"})
    dns_conf = json.dumps({"replicaCount": 3, "corefile": "lameduck 30s"})
    try:
        eks.update_addon(clusterName=CLUSTER_NAME, addonName="kube-proxy", configurationValues=proxy_conf, resolveConflicts="OVERWRITE")
        eks.update_addon(clusterName=CLUSTER_NAME, addonName="coredns", configurationValues=dns_conf, resolveConflicts="OVERWRITE")
        cw.put_metric_alarm(
            AlarmName=DNS_ALARM_NAME,
            Namespace="CWAgent",
            MetricName="ethtool_linklocal_allowance_exceeded",
            Statistic="Sum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=0.0,
            ComparisonOperator="GreaterThanThreshold"
        )
        return {"kube_proxy_mode": "nftables", "coredns_replicas": 3, "dns_alarm": DNS_ALARM_NAME}
    except ClientError as exc:
        raise RuntimeError(f"nftables/CoreDNS configuration failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[DNS_ALARM_NAME])
        return {"status": "DNS_THROTTLE_ALARM_DELETED", "alarm": DNS_ALARM_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
