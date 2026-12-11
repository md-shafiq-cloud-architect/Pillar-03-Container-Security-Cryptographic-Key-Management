# Topic: Amazon GuardDuty EKS Runtime Protection & CloudTrail Insights Anomaly Guard
# Keywords/Synonyms: GuardDuty, EKS Runtime Monitoring, CloudTrail Insights, Container Escape
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [1, 6, 7]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
TRAIL_NAME = os.getenv("CLOUDTRAIL_NAME", "org-eks-audit-trail")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnableGuardDutyEKSRuntimeAndTrailInsights",
            "Effect": "Allow",
            "Action": [
                "guardduty:CreateDetector",
                "guardduty:UpdateDetector",
                "guardduty:DeleteDetector",
                "cloudtrail:PutInsightSelectors"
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

def enable_eks_runtime_threat_detection(gd_client=None, ct_client=None):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    ct = ct_client or boto3.client("cloudtrail")
    features = [
        {"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"},
        {"Name": "EKS_RUNTIME_MONITORING", "Status": "ENABLED", "AdditionalConfiguration": [{"Name": "EKS_ADDON_MANAGEMENT", "Status": "ENABLED"}]}
    ]
    try:
        detector_id = gd.create_detector(Enable=True, Features=features)["DetectorId"]
        ct.put_insight_selectors(
            TrailName=TRAIL_NAME,
            InsightSelectors=[{"InsightType": "ApiCallRateInsight"}, {"InsightType": "ApiErrorRateInsight"}]
        )
        return {"detector_id": detector_id, "eks_runtime_monitoring": True, "cloudtrail_insights": True}
    except ClientError as exc:
        raise RuntimeError(f"GuardDuty/CloudTrail setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(detector_id, gd_client=None, ct_client=None):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    ct = ct_client or boto3.client("cloudtrail")
    try:
        ct.put_insight_selectors(TrailName=TRAIL_NAME, InsightSelectors=[])
        gd.delete_detector(DetectorId=detector_id)
        return {"status": "DETECTOR_AND_INSIGHTS_REMOVED", "detector_id": detector_id}
    except ClientError as exc:
        return {"status": "CLEANUP_SKIPPED", "reason": exc.response["Error"]["Code"]}

if __name__ == "__main__":
    print(json.dumps({"policy": LEAST_PRIVILEGE_POLICY["Version"], "ready": True}))
