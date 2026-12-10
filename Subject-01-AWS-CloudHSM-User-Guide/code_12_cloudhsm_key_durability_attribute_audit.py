# Topic: CloudHSM Key Attributes (Non-Extractable & Wrap-With-Trusted) Audit
# Keywords/Synonyms: CKA_EXTRACTABLE, CKA_WRAP_WITH_TRUSTED, CKA_TRUSTED, PKCS11, Key Policy
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [14, 73, 102, 117]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMKeyAttributeCompliance",
            "Effect": "Allow",
            "Action": ["cloudhsm:DescribeClusters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account: {account_id}")
    return account_id

def audit_pkcs11_key_attributes(key_metadata_list, sts_client=None):
    verify_account_lock(sts_client)
    violations = []
    for key in key_metadata_list:
        label = key.get("label", "unknown-key")
        extractable = key.get("CKA_EXTRACTABLE", True)
        wrap_with_trusted = key.get("CKA_WRAP_WITH_TRUSTED", False)
        if extractable and not wrap_with_trusted:
            violations.append(f"{label}: extractable key lacks CKA_WRAP_WITH_TRUSTED=True")
        if key.get("is_wrapping_key") and not key.get("CKA_TRUSTED", False):
            violations.append(f"{label}: wrapping key missing CO-signed CKA_TRUSTED=True")
    if violations:
        raise RuntimeError(f"Key attribute security violations: {violations}")
    return {"audited_keys": len(key_metadata_list), "compliance": "PASSED", "violations": []}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"status": "stateless_audit_no_cleanup"}

if __name__ == "__main__":
    print("Ready to audit PKCS#11 CKA_EXTRACTABLE and CKA_WRAP_WITH_TRUSTED policies")
