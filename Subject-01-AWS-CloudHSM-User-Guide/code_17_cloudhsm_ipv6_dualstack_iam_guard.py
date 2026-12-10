# Topic: CloudHSM Dual-Stack IPv6 Endpoint & IAM SourceIp Policy Audit
# Keywords/Synonyms: IPv6, Dual-Stack, aws:SourceIp, CIDR, Endpoint Compliance
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [18, 138, 143]

import ipaddress
import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMDualStackPolicyAudit",
            "Effect": "Allow",
            "Action": [
                "cloudhsm:DescribeClusters",
                "iam:GetPolicyVersion"
            ],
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

def audit_dualstack_source_ip_policy(policy_doc, sts_client=None):
    verify_account_lock(sts_client)
    has_ipv4 = False
    has_ipv6 = False
    for stmt in policy_doc.get("Statement", []):
        cond = stmt.get("Condition", {}).get("IpAddress", {})
        cidrs = cond.get("aws:SourceIp", [])
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        for cidr in cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == 4:
                has_ipv4 = True
            elif net.version == 6:
                has_ipv6 = True
    if has_ipv4 and not has_ipv6:
        raise RuntimeError("Dual-stack lock violation: IAM aws:SourceIp allows IPv4 but misses IPv6 CIDR ranges")
    return {"ipv4_configured": has_ipv4, "ipv6_configured": has_ipv6, "dualstack_compliant": has_ipv4 and has_ipv6}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"status": "stateless_audit_no_cleanup"}

if __name__ == "__main__":
    print("Ready to audit IAM aws:SourceIp policies for CloudHSM dual-stack IPv6 readiness")
