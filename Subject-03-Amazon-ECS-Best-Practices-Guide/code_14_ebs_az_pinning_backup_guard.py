# Topic: Amazon EBS Volume Single-AZ Placement Pinning & Snapshot Backup Guard
# Keywords/Synonyms: Amazon EBS, Availability Zone Pinning, Placement Constraint, EBS Encryption, Snapshot
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [5, 6]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifyEBSZoneAndEncryption",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVolumes",
                "ec2:CreateSnapshot",
                "ec2:DeleteSnapshot",
                "ecs:DescribeServices"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_ebs_az_and_encryption(cluster, service_name, volume_id, ecs_client=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    ecs = ecs_client or boto3.client("ecs")
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    if not vol.get("Encrypted"):
        raise ValueError(f"VIOLATION: EBS volume {volume_id} must be encrypted at rest.")
    vol_az = vol["AvailabilityZone"]
    svc = ecs.describe_services(cluster=cluster, services=[service_name])["services"][0]
    constraints = svc.get("placementConstraints", [])
    az_pinned = any(
        c.get("type") == "memberOf" and f"ecs.availability-zone == {vol_az}" in c.get("expression", "")
        for c in constraints
    )
    if not az_pinned:
        raise ValueError(f"VIOLATION: Service {service_name} must pin placement to EBS AZ {vol_az}.")
    snap = ec2.create_snapshot(VolumeId=volume_id, Description=f"Pre-deploy backup {service_name}")
    return {"volume_id": volume_id, "az": vol_az, "snapshot_id": snap["SnapshotId"]}

def cleanup_resources(snapshot_id, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
        return {"deleted_snapshot": snapshot_id, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return {"deleted_snapshot": snapshot_id, "status": "ALREADY_ABSENT"}
        raise
