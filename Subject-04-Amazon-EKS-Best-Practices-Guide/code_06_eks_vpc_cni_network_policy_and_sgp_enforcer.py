# Topic: Amazon VPC CNI Network Policy & Security Groups for Pods (SGP) Enforcer
# Keywords/Synonyms: VPC CNI, Network Policy, Security Groups for Pods, SGP, Trunk ENI
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 6, 15, 18]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
CLUSTER_NAME = os.getenv("EKS_CLUSTER_NAME", "prod-eks-core")
POD_SG_NAME = "eks-pod-rds-access-sg"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceVPCCNIPolicyAndPodSG",
            "Effect": "Allow",
            "Action": [
                "eks:UpdateAddon",
                "eks:DescribeAddon",
                "ec2:CreateSecurityGroup",
                "ec2:AuthorizeSecurityGroupEgress",
                "ec2:DeleteSecurityGroup",
                "ec2:DescribeVpcs"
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

def configure_cni_policy_and_pod_sg(vpc_id, eks_client=None, ec2_client=None):
    verify_account_lock()
    eks = eks_client or boto3.client("eks")
    ec2 = ec2_client or boto3.client("ec2")
    cni_conf = json.dumps({"enableNetworkPolicy": "true", "env": {"ENABLE_POD_ENI": "true", "DISABLE_TCP_EARLY_DEMUX": "true"}})
    try:
        eks.update_addon(clusterName=CLUSTER_NAME, addonName="vpc-cni", configurationValues=cni_conf, resolveConflicts="OVERWRITE")
        sg_id = ec2.create_security_group(GroupName=POD_SG_NAME, Description="Strict SGP for Pod", VpcId=vpc_id)["GroupId"]
        ec2.authorize_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]
        )
        return {"addon": "vpc-cni", "network_policy": True, "pod_sg_id": sg_id}
    except ClientError as exc:
        raise RuntimeError(f"VPC CNI / SGP setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sg_id, ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_security_group(GroupId=sg_id)
        return {"status": "POD_SG_DELETED", "sg_id": sg_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
