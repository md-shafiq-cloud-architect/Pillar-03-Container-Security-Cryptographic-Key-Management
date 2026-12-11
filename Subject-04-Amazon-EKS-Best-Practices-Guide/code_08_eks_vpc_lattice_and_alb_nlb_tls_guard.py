# Topic: Amazon VPC Lattice Service Network & ALB/NLB ACM TLS Encryption Guard
# Keywords/Synonyms: VPC Lattice, App Mesh Replacement, ACM TLS, ALB, Service Network
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [6, 14, 18, 28, 29]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SERVICE_NET_NAME = "eks-zero-trust-lattice-net"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageVPCLatticeAndACMValidation",
            "Effect": "Allow",
            "Action": [
                "vpc-lattice:CreateServiceNetwork",
                "vpc-lattice:PutAuthPolicy",
                "vpc-lattice:DeleteServiceNetwork",
                "acm:DescribeCertificate"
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

def enforce_lattice_and_tls_guard(cert_arn, lattice_client=None, acm_client=None):
    verify_account_lock()
    lattice = lattice_client or boto3.client("vpc-lattice")
    acm = acm_client or boto3.client("acm")
    try:
        cert_status = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["Status"]
        if cert_status != "ISSUED":
            raise ValueError(f"TLS_VIOLATION: ACM certificate status is {cert_status}, expected ISSUED")
        net = lattice.create_service_network(name=SERVICE_NET_NAME, authType="AWS_IAM")
        auth_policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "vpc-lattice-svcs:Invoke",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}
            }]
        }
        lattice.put_auth_policy(resourceIdentifier=net["id"], policy=json.dumps(auth_policy))
        return {"service_network_id": net["id"], "auth_type": "AWS_IAM", "tls_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"VPC Lattice / TLS guard failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(service_network_id, lattice_client=None):
    verify_account_lock()
    lattice = lattice_client or boto3.client("vpc-lattice")
    try:
        lattice.delete_service_network(serviceNetworkIdentifier=service_network_id)
        return {"status": "LATTICE_NETWORK_DELETED", "id": service_network_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
