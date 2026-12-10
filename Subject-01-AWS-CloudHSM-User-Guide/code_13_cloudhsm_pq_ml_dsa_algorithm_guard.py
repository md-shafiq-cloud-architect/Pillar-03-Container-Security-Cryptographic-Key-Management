# Topic: Post-Quantum ML-DSA & FIPS 140-3 Approved Algorithm Guard
# Keywords/Synonyms: ML-DSA, Post-Quantum, FIPS 140-3, Deprecation, 3DES, OpenSSL 3.5
# Cloud, Pillar & Subject: AWS | Pillar-03 | Subject-01
# Linked Notes: Subject-01 -> Notes [16, 88, 128, 143]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
APPROVED_ALGORITHMS = {"AES-256-GCM", "RSA-3072", "RSA-4096", "ECDSA-P384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
DEPRECATED_ALGORITHMS = {"3DES", "DES", "RC4", "MD5", "SHA-1", "RSA-PKCS1-V1_5-WRAP"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudHSMAlgorithmComplianceCheck",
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
        raise PermissionError(f"Blocked account: {account_id}")
    return account_id

def validate_cryptographic_algorithms(requested_algorithms, fips_mode=True, sts_client=None):
    verify_account_lock(sts_client)
    blocked = [alg for alg in requested_algorithms if alg.upper() in DEPRECATED_ALGORITHMS]
    if blocked:
        raise ValueError(f"Deprecated mechanisms blocked under FIPS 140-3 policy: {blocked}")
    unapproved = [alg for alg in requested_algorithms if alg.upper() not in APPROVED_ALGORITHMS]
    if fips_mode and unapproved:
        raise ValueError(f"Non-approved FIPS/PQC algorithms rejected: {unapproved}")
    return {"fips_mode": fips_mode, "validated_algorithms": requested_algorithms, "pqc_ready": any("ML-DSA" in a.upper() for a in requested_algorithms)}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"status": "stateless_validator_no_cleanup"}

if __name__ == "__main__":
    print("Ready to validate ML-DSA and FIPS 140-3 approved algorithms")
