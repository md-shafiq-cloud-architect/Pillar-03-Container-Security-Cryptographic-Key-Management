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
