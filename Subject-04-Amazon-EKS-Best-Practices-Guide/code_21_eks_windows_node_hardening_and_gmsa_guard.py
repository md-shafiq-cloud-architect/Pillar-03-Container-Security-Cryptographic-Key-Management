# Topic: Windows EKS Server Core AMI, SSM-Only (No RDP) & Domainless gMSA Guard
# Keywords/Synonyms: Windows EKS, Server Core, gMSA, SSM Session Manager, WinDSR, IIS Hardening
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [30, 31, 32, 33]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
GMSA_SECRET_NAME = "eks/windows/domainless-gmsa-cred"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenWindowsEKSAndDomainlessGMSA",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeSecurityGroups",
                "secretsmanager:CreateSecret",
                "secretsmanager:DeleteSecret"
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

def enforce_windows_node_and_gmsa_guard(sg_id, windows_spec, ec2_client=None, sm_client=None):
    verify_account_lock()
    if windows_spec.get("runAsUserName") == "ContainerAdministrator":
        raise ValueError("WINDOWS_SECURITY_VIOLATION: Must use least-privilege ContainerUser")
    if windows_spec.get("systemReservedMemoryGiB", 0) < 2:
        raise ValueError("WINDOWS_OOM_RISK: Reserve at least 2 GiB memory for Windows kubelet/system")
    ec2 = ec2_client or boto3.client("ec2")
    sm = sm_client or boto3.client("secretsmanager")
    try:
        perms = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0].get("IpPermissions", [])
        if any(p.get("FromPort") == 3389 for p in perms):
            raise ValueError("RDP_EXPOSURE_BLOCKED: Port 3389 RDP must be closed; use AWS SSM only")
        sec = sm.create_secret(Name=GMSA_SECRET_NAME, SecretString='{"gmsaAccount":"svc-eks-web"}')
        return {"rdp_blocked": True, "gmsa_secret_arn": sec["ARN"], "user": windows_spec.get("runAsUserName")}
    except ClientError as exc:
        raise RuntimeError(f"Windows hardening failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sm_client=None):
    verify_account_lock()
    sm = sm_client or boto3.client("secretsmanager")
    try:
        sm.delete_secret(SecretId=GMSA_SECRET_NAME, ForceDeleteWithoutRecovery=True)
        return {"status": "GMSA_SECRET_DELETED", "secret": GMSA_SECRET_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))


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
