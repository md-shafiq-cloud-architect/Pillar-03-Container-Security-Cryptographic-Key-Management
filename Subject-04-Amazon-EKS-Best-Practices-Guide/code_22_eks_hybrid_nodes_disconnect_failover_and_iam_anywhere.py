# Topic: EKS Hybrid Nodes Network Disconnect Failover & IAM Roles Anywhere Guard
# Keywords/Synonyms: EKS Hybrid Nodes, Network Disconnection, IAM Roles Anywhere, TolerationSeconds
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [33, 34]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HYBRID_PROFILE_NAME = "eks-hybrid-nodes-12hr-profile"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageRolesAnywhereForHybridNodes",
            "Effect": "Allow",
            "Action": [
                "rolesanywhere:CreateProfile",
                "rolesanywhere:DeleteProfile"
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

def configure_hybrid_disconnect_resilience(hybrid_role_arn, workload_spec, ra_client=None):
    verify_account_lock()
    if workload_spec.get("unreachableTolerationSeconds", 300) < 1800:
        raise ValueError("HYBRID_FAILOVER_RISK: Set node.kubernetes.io/unreachable tolerationSeconds >= 1800s")
    if workload_spec.get("cniMode") == "cilium-bgp":
        raise ValueError("HYBRID_NETWORK_RISK: Use MetalLB L2 mode instead of Cilium BGP for disconnect stability")
    ra = ra_client or boto3.client("rolesanywhere")
    try:
        prof = ra.create_profile(
            name=HYBRID_PROFILE_NAME, roleArns=[hybrid_role_arn], durationSeconds=43200, enabled=True
        )["profile"]
        return {"profile_id": prof["profileId"], "session_hours": 12, "disconnect_safe": True}
    except ClientError as exc:
        raise RuntimeError(f"Hybrid Roles Anywhere setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(profile_id, ra_client=None):
    verify_account_lock()
    ra = ra_client or boto3.client("rolesanywhere")
    try:
        ra.delete_profile(profileId=profile_id)
        return {"status": "HYBRID_PROFILE_DELETED", "profile_id": profile_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
