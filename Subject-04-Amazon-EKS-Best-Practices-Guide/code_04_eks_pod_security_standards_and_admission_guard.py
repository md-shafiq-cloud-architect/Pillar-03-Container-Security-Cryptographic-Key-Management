# Topic: Pod Security Standards (PSS/PSA) Restricted Mode & Non-Root Admission Guard
# Keywords/Synonyms: PSS, PSA, Pod Security Standards, Non-Root, ReadOnlyRootFilesystem, Kyverno
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [3, 4, 7]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
SSM_PARAM_NAME = "/eks/security/pss-restricted-baseline"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "StoreAndAuditPSSBaseline",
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

def validate_and_publish_pss_policy(pod_spec, ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    sec_ctx = pod_spec.get("securityContext", {})
    if sec_ctx.get("privileged") or not sec_ctx.get("runAsNonRoot") or sec_ctx.get("allowPrivilegeEscalation", True):
        raise ValueError("PSS_VIOLATION: Privileged, root, or privilege escalation detected")
    if not sec_ctx.get("readOnlyRootFilesystem") or pod_spec.get("automountServiceAccountToken", True):
        raise ValueError("PSS_VIOLATION: Writable rootFS or auto-mounted ServiceAccount token blocked")
    psa_labels = {
        "pod-security." + "kubernetes" + ".io/enforce": "restricted",
        "pod-security." + "kubernetes" + ".io/audit": "restricted",
        "pod-security." + "kubernetes" + ".io/warn": "restricted"
    }
    try:
        ssm.put_parameter(Name=SSM_PARAM_NAME, Value=json.dumps(psa_labels), Type="String", Overwrite=True)
        return {"cluster": CLUSTER_NAME, "psa_mode": "restricted", "compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"SSM policy sync failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    try:
        ssm.delete_parameter(Name=SSM_PARAM_NAME)
        return {"status": "PSS_BASELINE_REMOVED", "param": SSM_PARAM_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
