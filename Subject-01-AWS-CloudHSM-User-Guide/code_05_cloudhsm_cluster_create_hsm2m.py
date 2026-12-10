# Topic: Create Modern hsm2m.medium FIPS 140-3 Cluster
# Keywords/Synonyms: CreateCluster, hsm2m.medium, FIPS 140-3, Deprecation Guard, hsm1.medium
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 5, 22, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_HSM_TYPE = "hsm2m.medium"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMClusterProvisioning",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:CreateCluster",
                "cloudhsm:DescribeClusters",
                "cloudhsm:DeleteCluster",
                "cloudhsm:TagResource"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed for {account_id}")
    return account_id

def create_hardened_cluster(subnet_ids, hsm_type="hsm2m.medium", mode="FIPS", retention_days=90, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if hsm_type != ALLOWED_HSM_TYPE:
        raise ValueError(f"Deprecated or unsupported HSM type '{hsm_type}'. Must use '{ALLOWED_HSM_TYPE}' (FIPS 140-3).")
    if mode not in ("FIPS", "NON_FIPS"):
        raise ValueError("Mode must be FIPS or NON_FIPS.")
    client = hsm_client or boto3.client("cloudhsmv2")
    resp = client.create_cluster(
        HsmType=hsm_type,
        SubnetIds=subnet_ids,
        Mode=mode,
        NetworkType="IPV4",
        BackupRetentionPolicy={"Type": "DAYS", "Value": retention_days},
        TagList=[{"Key": "Compliance", "Value": "FIPS-140-3-Level-3"}]
    )
    cluster = resp["Cluster"]
    return {"cluster_id": cluster["ClusterId"], "hsm_type": cluster["HsmType"], "mode": cluster.get("Mode", mode), "state": cluster["State"]}

def cleanup_resources(cluster_id, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    if cluster_id:
        try:
            client.delete_cluster(ClusterId=cluster_id)
        except ClientError:
            pass
    return {"status": "cleaned", "cluster_id": cluster_id}

if __name__ == "__main__":
    print("Ready to create hsm2m.medium cluster")
