# Topic: Initialize CloudHSM Cluster with Signed Cluster Certificate
# Keywords/Synonyms: InitializeCluster, ClusterCertificate, TrustAnchor, Customer CA
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [9, 10, 24, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMInitializeCluster",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:InitializeCluster",
                "cloudhsm:DescribeClusters"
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

def initialize_cluster_with_ca(cluster_id, signed_cluster_cert_pem, trust_anchor_pem, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if "BEGIN CERTIFICATE" not in signed_cluster_cert_pem or "BEGIN CERTIFICATE" not in trust_anchor_pem:
        raise ValueError("Both signed_cluster_cert_pem and trust_anchor_pem must be valid PEM certificates.")
    client = hsm_client or boto3.client("cloudhsmv2")
    cluster = client.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"][0]
    if cluster["State"] == "INITIALIZED":
        return {"cluster_id": cluster_id, "state": "INITIALIZED", "message": "Already initialized"}
    resp = client.initialize_cluster(
        ClusterId=cluster_id,
        SignedCert=signed_cluster_cert_pem,
        TrustAnchor=trust_anchor_pem
    )
    return {"cluster_id": cluster_id, "state": resp["State"], "state_message": resp.get("StateMessage", "")}

def cleanup_resources(cluster_id, cert_files=None, sts_client=None):
    verify_account_lock(sts_client)
    removed = []
    for path in (cert_files or []):
        if os.path.exists(path):
            os.remove(path)
            removed.append(path)
    return {"status": "cleaned_local_certs", "cluster_id": cluster_id, "removed": removed}

if __name__ == "__main__":
    print("Ready to initialize CloudHSM cluster with customer CA trust anchor")
