# Topic: Automated EKS Incident Response Quarantine, Node Termination Lock & Forensics Snapshot
# Keywords/Synonyms: Incident Response, Forensics, Quarantine SG, Termination Protection, EBS Snapshot
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [8]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QUARANTINE_SG_NAME = "eks-forensics-quarantine-sg"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IsolateCompromisedNodeAndCaptureSnapshot",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateSecurityGroup",
                "ec2:RevokeSecurityGroupEgress",
                "ec2:ModifyInstanceAttribute",
                "ec2:CreateSnapshot",
                "ec2:DeleteSnapshot",
                "ec2:DeleteSecurityGroup"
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

def quarantine_and_snapshot_node(vpc_id, instance_id, volume_id, ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        q_sg = ec2.create_security_group(GroupName=QUARANTINE_SG_NAME, Description="Zero-Traffic Forensics Isolation", VpcId=vpc_id)["GroupId"]
        ec2.revoke_security_group_egress(
            GroupId=q_sg,
            IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        )
        ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[q_sg], DisableApiTermination={"Value": True})
        snap = ec2.create_snapshot(
            VolumeId=volume_id,
            Description=f"Forensic-Capture-{instance_id}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "Investigation", "Value": "Active"}]}]
        )
        return {"quarantine_sg": q_sg, "instance_id": instance_id, "snapshot_id": snap["SnapshotId"]}
    except ClientError as exc:
        raise RuntimeError(f"Forensic isolation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(instance_id, q_sg, snapshot_id, ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.modify_instance_attribute(InstanceId=instance_id, DisableApiTermination={"Value": False})
        ec2.delete_snapshot(SnapshotId=snapshot_id)
        ec2.delete_security_group(GroupId=q_sg)
        return {"status": "FORENSIC_ARTIFACTS_CLEANED", "snapshot_id": snapshot_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
