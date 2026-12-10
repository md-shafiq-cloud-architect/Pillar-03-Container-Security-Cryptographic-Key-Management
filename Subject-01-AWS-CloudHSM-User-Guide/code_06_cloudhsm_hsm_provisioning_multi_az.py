# Topic: Multi-AZ CloudHSM High-Availability & Key Durability Provisioning
# Keywords/Synonyms: CreateHsm, Multi-AZ, High Availability, Key Durability, 3 AZs
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 6, 23, 143]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MIN_PRODUCTION_HSMS = 3

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMMultiAZProvisioning",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:CreateHsm",
                "cloudhsm:DeleteHsm",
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
        raise PermissionError(f"Blocked rogue account: {account_id}")
    return account_id

def provision_multi_az_hsms(cluster_id, availability_zones, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    unique_azs = list(dict.fromkeys(availability_zones))
    if len(unique_azs) < MIN_PRODUCTION_HSMS:
        raise ValueError(f"Durability guardrail: require at least {MIN_PRODUCTION_HSMS} distinct AZs, got {len(unique_azs)}")
    client = hsm_client or boto3.client("cloudhsmv2")
    cluster_info = client.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"][0]
    existing_azs = {h["AvailabilityZone"] for h in cluster_info.get("Hsms", []) if h.get("State") != "DELETED"}
    created_hsms = []
    for az in unique_azs:
        if az not in existing_azs:
            resp = client.create_hsm(ClusterId=cluster_id, AvailabilityZone=az)
            created_hsms.append({"hsm_id": resp["Hsm"]["HsmId"], "az": az, "state": resp["Hsm"]["State"]})
    return {"cluster_id": cluster_id, "provisioned": created_hsms, "total_target_azs": len(unique_azs)}

def cleanup_resources(cluster_id, hsm_ids=None, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    for hid in (hsm_ids or []):
        try:
            client.delete_hsm(ClusterId=cluster_id, HsmId=hid)
        except ClientError:
            pass
    return {"status": "cleaned", "cluster_id": cluster_id, "deleted_hsms": hsm_ids or []}

if __name__ == "__main__":
    print("Ready to provision 3-AZ CloudHSM instances for durability")
