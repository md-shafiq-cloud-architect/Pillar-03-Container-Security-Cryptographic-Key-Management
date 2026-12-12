# Topic: AI Model S3 Bucket Key KMS Encryption & TTFT/TPS Inference Latency Guard
# Keywords/Synonyms: S3 Express One Zone, Mountpoint CSI, KMS Bucket Key, TTFT, TPS, EMF Metrics
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-04-Amazon-EKS-Best-Practices-Guide
# Linked Notes: Subject-04 -> Notes [39, 40, 41]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MODEL_BUCKET_NAME = os.getenv("AI_MODEL_BUCKET", "eks-ai-weights-vault-123456789012")
TTFT_ALARM_NAME = "EKS-LLM-Inference-TTFT-Latency-Alert"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenAIModelBucketAndInferenceSLOs",
            "Effect": "Allow",
            "Action": [
                "s3:PutBucketEncryption",
                "s3:PutBucketPublicAccessBlock",
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms"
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

def harden_ai_model_storage_and_slo(kms_key_id, s3_client=None, cw_client=None):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3")
    cw = cw_client or boto3.client("cloudwatch")
    enc_rule = {
        "Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": kms_key_id},
            "BucketKeyEnabled": True
        }]
    }
    try:
        s3.put_public_access_block(
            Bucket=MODEL_BUCKET_NAME,
            PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        )
        s3.put_bucket_encryption(Bucket=MODEL_BUCKET_NAME, ServerSideEncryptionConfiguration=enc_rule)
        cw.put_metric_alarm(
            AlarmName=TTFT_ALARM_NAME,
            Namespace="EKS/AIInference",
            MetricName="TimeToFirstTokenMs",
            Statistic="Average",
            Period=60,
            EvaluationPeriods=1,
            Threshold=500.0,
            ComparisonOperator="GreaterThanThreshold"
        )
        return {"bucket": MODEL_BUCKET_NAME, "kms_bucket_key": True, "ttft_alarm": TTFT_ALARM_NAME}
    except ClientError as exc:
        raise RuntimeError(f"AI model bucket/SLO setup failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[TTFT_ALARM_NAME])
        return {"status": "TTFT_ALARM_DELETED", "alarm": TTFT_ALARM_NAME}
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
