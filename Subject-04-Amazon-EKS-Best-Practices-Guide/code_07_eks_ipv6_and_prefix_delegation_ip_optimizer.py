# Topic: EKS IPv6 Dual-Stack & Prefix Delegation IP Exhaustion Optimizer
# Keywords/Synonyms: IPv6, Prefix Delegation, VPC CNI, IP Exhaustion, Subnet Reservation
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [14, 15, 16, 17, 18]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
SUBNET_ID = os.getenv("EKS_SUBNET_ID", "subnet-0123456789abcdef0")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OptimizeVPCCNIPrefixAndIPv6",
            "Effect": "Allow",
            "Action": [
                "eks:DescribeCluster",
                "eks:UpdateAddon",
                "ec2:CreateSubnetCidrReservation",
                "ec2:DeleteSubnetCidrReservation",
                "ec2:DescribeSubnets"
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

def optimize_ip_allocation(cidr_block, eks_client=None, ec2_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    ec2 = ec2_client or boto3.client("ec2")
    cluster = eks.describe_cluster(name=CLUSTER_NAME)["cluster"]
    ip_family = cluster.get("kubernetesNetworkConfig", {}).get("ipFamily", "ipv4")
    cni_env = {"ENABLE_PREFIX_DELEGATION": "true", "WARM_PREFIX_TARGET": "1", "WARM_IP_TARGET": "5"}
    try:
        eks.update_addon(
            clusterName=CLUSTER_NAME,
            addonName="vpc-cni",
            configurationValues=json.dumps({"env": cni_env}),
            resolveConflicts="OVERWRITE"
        )
        res_id = None
        if ip_family == "ipv4":
            res = ec2.create_subnet_cidr_reservation(SubnetId=SUBNET_ID, Cidr=cidr_block, ReservationType="prefix")
            res_id = res["SubnetCidrReservation"]["SubnetCidrReservationId"]
        return {"cluster": CLUSTER_NAME, "ip_family": ip_family, "prefix_mode": True, "reservation_id": res_id}
    except ClientError as exc:
        raise RuntimeError(f"IP optimization failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(reservation_id, ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    if not reservation_id:
        return {"status": "NO_RESERVATION_TO_CLEAN"}
    try:
        ec2.delete_subnet_cidr_reservation(SubnetCidrReservationId=reservation_id)
        return {"status": "SUBNET_RESERVATION_DELETED", "reservation_id": reservation_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
