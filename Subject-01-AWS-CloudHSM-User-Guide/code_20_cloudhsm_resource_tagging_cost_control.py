# Topic: CloudHSM Mandatory Tagging & Idle Cluster Cost Control
# Keywords/Synonyms: TagResource, ListTags, Cost Optimization, Scale-to-Zero, Governance
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [142, 145, 149]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REQUIRED_TAG_KEYS = {"Owner", "Environment", "DataClassification"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMTaggingAndCostGovernance",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:DescribeClusters",
                "cloudhsm:ListTags",
                "cloudhsm:TagResource",
                "cloudhsm:DeleteHsm"
            ],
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

def enforce_tags_and_scale_idle_cluster(cluster_id, default_tags=None, scale_down_idle=False, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    existing_tags = {t["Key"]: t["Value"] for t in client.list_tags(ResourceId=cluster_id).get("TagList", [])}
    missing_keys = REQUIRED_TAG_KEYS - set(existing_tags.keys())
    if missing_keys and default_tags:
        patch = [{"Key": k, "Value": default_tags[k]} for k in missing_keys if k in default_tags]
        if patch:
            client.tag_resource(ResourceId=cluster_id, TagList=patch)
    removed_hsms = []
    if scale_down_idle:
        cluster = client.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"][0]
        for hsm in cluster.get("Hsms", []):
            client.delete_hsm(ClusterId=cluster_id, HsmId=hsm["HsmId"])
            removed_hsms.append(hsm["HsmId"])
    return {"cluster_id": cluster_id, "missing_tags_patched": list(missing_keys), "scaled_down_hsms": removed_hsms}

def cleanup_resources(cluster_id, tag_keys=None, hsm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    client = hsm_client or boto3.client("cloudhsmv2")
    if tag_keys:
        try:
            client.untag_resource(ResourceId=cluster_id, TagKeyList=tag_keys)
        except ClientError:
            pass
    return {"status": "cleaned_tags", "cluster_id": cluster_id}

if __name__ == "__main__":
    print("Ready to enforce CloudHSM mandatory tagging and idle cost control")
