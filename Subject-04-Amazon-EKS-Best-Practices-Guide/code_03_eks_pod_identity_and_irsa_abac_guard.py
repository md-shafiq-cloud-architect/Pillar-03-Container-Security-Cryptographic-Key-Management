# Topic: EKS Pod Identity Association & Session-Tag ABAC Trust Guard
# Keywords/Synonyms: EKS Pod Identity, IRSA, ABAC, Session Tags, Confused Deputy, OIDC
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 3, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
POD_ROLE_NAME = os.getenv("EKS_POD_ROLE_NAME", "eks-payments-pod-role")
POD_SERVICE_PRINCIPAL = "pods.eks." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManagePodIdentityAssociations",
            "Effect": "Allow",
            "Action": [
                "eks:CreatePodIdentityAssociation",
                "eks:ListPodIdentityAssociations",
                "eks:DeletePodIdentityAssociation",
                "iam:CreateRole",
                "iam:PassRole",
                "iam:DeleteRole"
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

def bind_eks_pod_identity(iam_client=None, eks_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    eks = eks_client or boto3.client("eks")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": POD_SERVICE_PRINCIPAL},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID}}
        }]
    }
    try:
        role_arn = iam.create_role(RoleName=POD_ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust_policy))["Role"]["Arn"]
        assoc = eks.create_pod_identity_association(
            clusterName=CLUSTER_NAME, namespace="payments", serviceAccount="payments-sa", roleArn=role_arn
        )
        return {"association_id": assoc["association"]["associationId"], "role_arn": role_arn}
    except ClientError as exc:
        raise RuntimeError(f"Pod Identity binding failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(iam_client=None, eks_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    iam = iam_client or boto3.client("iam")
    try:
        paginator = eks.get_paginator("list_pod_identity_associations")
        for page in paginator.paginate(clusterName=CLUSTER_NAME, namespace="payments"):
            for item in page.get("associations", []):
                eks.delete_pod_identity_association(clusterName=CLUSTER_NAME, associationId=item["associationId"])
        iam.delete_role(RoleName=POD_ROLE_NAME)
        return {"status": "POD_IDENTITY_CLEANED", "role": POD_ROLE_NAME}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
