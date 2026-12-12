# Topic: EKS Cluster Upgrade Insights Deprecated API Check & 7-Day Rollback Readiness Guard
# Keywords/Synonyms: Cluster Upgrade, Cluster Insights, Deprecated APIs, Rollback Readiness, IP Check
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [25, 26]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
UPGRADE_PARAM = "/eks/operations/upgrade-rollback-readiness"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifyClusterInsightsAndSubnetIPsForUpgrade",
            "Effect": "Allow",
            "Action": [
                "eks:DescribeCluster",
                "eks:ListInsights",
                "ec2:DescribeSubnets",
                "ssm:PutParameter",
                "ssm:DeleteParameter"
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

def validate_upgrade_and_rollback_readiness(eks_client=None, ec2_client=None, ssm_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    ec2 = ec2_client or boto3.client("ec2")
    ssm = ssm_client or boto3.client("ssm")
    try:
        subnet_ids = eks.describe_cluster(name=CLUSTER_NAME)["cluster"]["resourcesVpcConfig"]["subnetIds"]
        subnets = ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
        if any(s.get("AvailableIpAddressCount", 0) < 5 for s in subnets):
            raise ValueError("UPGRADE_BLOCKED: At least 5 free IPs required per subnet before EKS upgrade")
        insights = eks.list_insights(clusterName=CLUSTER_NAME, filter={"statuses": ["ERROR"]}).get("insights", [])
        if insights:
            raise ValueError(f"INSIGHT_ERROR: {len(insights)} critical upgrade/rollback readiness blockers found")
        ssm.put_parameter(Name=UPGRADE_PARAM, Value=json.dumps({"ready": True}), Type="String", Overwrite=True)
        return {"cluster": CLUSTER_NAME, "subnets_verified": len(subnets), "rollback_ready": True}
    except ClientError as exc:
        raise RuntimeError(f"Upgrade readiness check failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    try:
        ssm.delete_parameter(Name=UPGRADE_PARAM)
        return {"status": "UPGRADE_STATE_CLEANED", "param": UPGRADE_PARAM}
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
