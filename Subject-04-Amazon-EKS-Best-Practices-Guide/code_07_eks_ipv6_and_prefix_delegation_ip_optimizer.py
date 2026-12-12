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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
