# Topic: Amazon ECR Historical Image Replication Backfill Orchestrator (Oct 2026+)
# Keywords/Synonyms: Replication Backfill, Historical Images, ECR DR Sync, Backfill Monitor
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-05-Amazon-ECR-User-Guide
# Linked Notes: Subject-05 -> Notes [9, 10, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DR_REGION = os.getenv("ECR_DR_REGION", "us-west-2")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrchestrateECRReplicationBackfill",
            "Effect": "Allow",
            "Action": [
                "ecr:StartReplicationBackfill",
                "ecr:StopReplicationBackfill",
                "ecr:ListReplicationBackfills"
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

def start_historical_replication_backfill(dest_registry_id, ecr_client=None):
    verify_account_lock()
    if not dest_registry_id or len(dest_registry_id) != 12:
        raise ValueError("BACKFILL_ERROR: Valid 12-digit destination registry ID is mandatory")
    ecr = ecr_client or boto3.client("ecr")
    try:
        resp = ecr.start_replication_backfill(destination={"region": DR_REGION, "registryId": dest_registry_id})
        return {"backfill_id": resp["replicationBackfillId"], "status": resp["status"], "region": DR_REGION}
    except ClientError as exc:
        raise RuntimeError(f"Replication backfill start failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(backfill_id, ecr_client=None):
    verify_account_lock()
    ecr = ecr_client or boto3.client("ecr")
    try:
        ecr.stop_replication_backfill(replicationBackfillId=backfill_id)
        return {"status": "BACKFILL_STOPPED", "backfill_id": backfill_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
