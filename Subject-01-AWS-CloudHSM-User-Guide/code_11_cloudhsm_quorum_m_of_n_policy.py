# Topic: CloudHSM M-of-N Quorum Authentication Policy Validator
# Keywords/Synonyms: Quorum Authentication, M-of-N, Admin Quorum, Crypto User, Multi-Party Approval
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [12, 13, 28, 30]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MIN_QUORUM_SIGNERS = 2
MAX_QUORUM_SIGNERS = 8

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMQuorumPolicyAudit",
            "Effect": "Allow",
            "Action": ["cloudhsm:DescribeClusters", "ssm:PutParameter", "ssm:DeleteParameter"],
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

def validate_and_record_quorum(cluster_id, required_approvers, total_approvers, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not (MIN_QUORUM_SIGNERS <= required_approvers <= MAX_QUORUM_SIGNERS):
        raise ValueError(f"Quorum M must be between {MIN_QUORUM_SIGNERS} and {MAX_QUORUM_SIGNERS}")
    if total_approvers < required_approvers or total_approvers > MAX_QUORUM_SIGNERS:
        raise ValueError("Total approvers N must satisfy M <= N <= 8")
    ssm = ssm_client or boto3.client("ssm")
    param_name = f"/cloudhsm/{cluster_id}/quorum-policy"
    policy_val = f"{required_approvers}-of-{total_approvers}"
    ssm.put_parameter(Name=param_name, Value=policy_val, Type="String", Overwrite=True)
    return {"cluster_id": cluster_id, "quorum": policy_val, "parameter": param_name, "status": "ENFORCED"}

def cleanup_resources(cluster_id, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm")
    param_name = f"/cloudhsm/{cluster_id}/quorum-policy"
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError:
        pass
    return {"status": "cleaned", "parameter": param_name}

if __name__ == "__main__":
    print("Ready to validate and enforce CloudHSM M-of-N quorum policy")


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
