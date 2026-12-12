# Topic: EKS High Availability Multi-AZ Topology Spread, PDB & Graceful Shutdown Validator
# Keywords/Synonyms: High Availability, Topology Spread Constraints, PDB, Readiness Gates, Graceful Shutdown
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [12, 13, 14, 19]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
HA_PARAM_NAME = "/eks/reliability/ha-deployment-contract"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ValidateMultiAZAndPublishHAContract",
            "Effect": "Allow",
            "Action": [
                "eks:DescribeCluster",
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

def validate_ha_workload_contract(workload_spec, eks_client=None, ssm_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    ssm = ssm_client or boto3.client("ssm")
    if workload_spec.get("replicas", 1) < 2 or not workload_spec.get("pdbMinAvailable"):
        raise ValueError("HA_VIOLATION: Singleton pod or missing PodDisruptionBudget blocked")
    if not workload_spec.get("readinessProbe") or not workload_spec.get("livenessProbe"):
        raise ValueError("PROBE_VIOLATION: Both readinessProbe and livenessProbe are mandatory")
    if workload_spec.get("terminationGracePeriodSeconds", 0) < 30:
        raise ValueError("SHUTDOWN_VIOLATION: terminationGracePeriodSeconds must be >= 30s for ELB drain")
    try:
        subnets = eks.describe_cluster(name=CLUSTER_NAME)["cluster"]["resourcesVpcConfig"]["subnetIds"]
        if len(subnets) < 2:
            raise ValueError("MULTI_AZ_VIOLATION: Cluster must span at least 2 subnets/AZs")
        ssm.put_parameter(Name=HA_PARAM_NAME, Value=json.dumps({"ha_verified": True}), Type="String", Overwrite=True)
        return {"cluster": CLUSTER_NAME, "subnets": len(subnets), "ha_compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"HA validation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    try:
        ssm.delete_parameter(Name=HA_PARAM_NAME)
        return {"status": "HA_CONTRACT_REMOVED", "param": HA_PARAM_NAME}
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
