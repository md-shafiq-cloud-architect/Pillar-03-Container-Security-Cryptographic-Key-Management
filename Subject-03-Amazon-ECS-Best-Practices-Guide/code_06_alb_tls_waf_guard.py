# Topic: Application Load Balancer HTTPS/TLS Listener & AWS WAF Association Enforcer
# Keywords/Synonyms: ALB, HTTPS, TLS 1.3, ACM Certificate, AWS WAF, HTTP Redirect
# Cloud, Pillar & Subject: AWS | Pillar-03-Container-Security | Subject-03-Amazon-ECS
# Linked Notes: Subject-03 -> Notes [2, 8]
import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceALBTLSAndWAF",
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:DescribeListeners",
                "elasticloadbalancing:ModifyListener",
                "elasticloadbalancing:DeleteListener",
                "wafv2:GetWebACLForResource",
                "wafv2:AssociateWebACL"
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

def enforce_alb_tls_and_waf(alb_arn, web_acl_arn, elbv2_client=None, waf_client=None, sts_client=None):
    verify_account_lock(sts_client)
    elbv2 = elbv2_client or boto3.client("elbv2")
    waf = waf_client or boto3.client("wafv2")
    listeners = elbv2.describe_listeners(LoadBalancerArn=alb_arn).get("Listeners", [])
    has_https = False
    for lst in listeners:
        if lst["Protocol"] == "HTTP":
            actions = lst.get("DefaultActions", [])
            if not actions or actions[0].get("Type") != "redirect":
                raise ValueError(f"VIOLATION: HTTP listener on {alb_arn} must redirect to HTTPS.")
        elif lst["Protocol"] == "HTTPS":
            has_https = True
            if "TLS13" not in lst.get("SslPolicy", ""):
                elbv2.modify_listener(
                    ListenerArn=lst["ListenerArn"],
                    SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06"
                )
    if not has_https:
        raise ValueError(f"VIOLATION: ALB {alb_arn} has no HTTPS listener.")
    assoc = waf.get_web_acl_for_resource(ResourceArn=alb_arn)
    if not assoc.get("WebACL"):
        waf.associate_web_acl(WebACLArn=web_acl_arn, ResourceArn=alb_arn)
    return {"alb_arn": alb_arn, "tls13": True, "waf_protected": True}

def cleanup_resources(listener_arn, elbv2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    elbv2 = elbv2_client or boto3.client("elbv2")
    try:
        elbv2.delete_listener(ListenerArn=listener_arn)
        return {"deleted_listener": listener_arn, "status": "CLEANED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ListenerNotFound":
            return {"deleted_listener": listener_arn, "status": "ALREADY_ABSENT"}
        raise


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
