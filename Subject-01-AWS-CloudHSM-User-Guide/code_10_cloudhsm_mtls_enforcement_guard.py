# Topic: CloudHSM hsm2m.medium Mutual TLS (mTLS) Trust Anchor Guard
# Keywords/Synonyms: mTLS, Mutual TLS, hsm2m.medium, Trust Anchor, End-to-End Encryption
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 10, 11, 24, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMmTLSAudit",
            "Effect": "Allow",
            "Action": ["cloudhsm:DescribeClusters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked account: {account_id}")
    return account_id

def enforce_mtls_compliance(cluster_id, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    clusters = client.describe_clusters(Filters={"clusterIds": [cluster_id]}).get("Clusters", [])
    if not clusters:
        raise ValueError(f"Cluster {cluster_id} not found")
    cluster = clusters[0]
    hsm_type = cluster.get("HsmType")
    if hsm_type != "hsm2m.medium":
        raise RuntimeError(f"mTLS enforcement error: {hsm_type} does not meet modern hsm2m.medium mTLS standard")
    trust_anchor = cluster.get("Certificates", {}).get("TrustAnchorCertificate", "")
    if "BEGIN CERTIFICATE" not in trust_anchor:
        raise RuntimeError("mTLS violation: missing valid TrustAnchorCertificate on cluster")
    return {"cluster_id": cluster_id, "hsm_type": hsm_type, "mtls_status": "ENFORCED", "state": cluster["State"]}

def cleanup_resources(cluster_id, sts_client=None):
    verify_account_lock(sts_client)
    return {"status": "audit_only_no_cleanup_needed", "cluster_id": cluster_id}

if __name__ == "__main__":
    print("Ready to verify mTLS TrustAnchor enforcement on hsm2m.medium cluster")
