# Subject-01: AWS CloudHSM User Guide (Hardened Production Vault)

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Pillar:** Pillar-03 — Container Security & Cryptographic Key Management  
**Compliance Baseline:** FIPS 140-3 Level 3 (`hsm2m.medium`), Post-Quantum `ML-DSA`, Multi-AZ Durability, Zero-Trust mTLS

---

## Part I & II: Senior Architect X-Ray, Control Matrix & Kill-Switch Manual

### `code_01_cloudhsm_iam_admin_group.py` (`Subject-01 -> Notes [4, 5, 143]`)
- **Architecture Scope:** CloudHSM Least-Privilege IAM Admin Group.
- **Search Keywords:** `CloudHSM, IAM, Group, Policy, Least-Privilege, CST`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_02_cloudhsm_service_linked_role.py` (`Subject-01 -> Notes [4, 5, 140, 143, 148]`)
- **Architecture Scope:** CloudHSM Service-Linked Role & Audit Log Group.
- **Search Keywords:** `AWSServiceRoleForCloudHSM, Service-Linked Role, CloudWatch Logs, Audit`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_03_cloudhsm_vpc_private_subnets.py` (`Subject-01 -> Notes [2, 5, 18, 143]`)
- **Architecture Scope:** Dedicated CloudHSM VPC & Multi-AZ Private Subnets.
- **Search Keywords:** `VPC, Private Subnets, Multi-AZ, Network Isolation, CIDR`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_04_cloudhsm_vpc_endpoint_privatelink.py` (`Subject-01 -> Notes [18, 52, 144]`)
- **Architecture Scope:** CloudHSM PrivateLink Interface VPC Endpoint.
- **Search Keywords:** `PrivateLink, Interface Endpoint, cloudhsmv2, PrivateDNS, Zero-Internet`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_05_cloudhsm_cluster_create_hsm2m.py` (`Subject-01 -> Notes [2, 5, 22, 143]`)
- **Architecture Scope:** Create Modern hsm2m.medium FIPS 140-3 Cluster.
- **Search Keywords:** `CreateCluster, hsm2m.medium, FIPS 140-3, Deprecation Guard, hsm1.medium`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_06_cloudhsm_hsm_provisioning_multi_az.py` (`Subject-01 -> Notes [2, 6, 23, 143]`)
- **Architecture Scope:** Multi-AZ CloudHSM High-Availability & Key Durability Provisioning.
- **Search Keywords:** `CreateHsm, Multi-AZ, High Availability, Key Durability, 3 AZs`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_07_cloudhsm_security_group_lockdown.py` (`Subject-01 -> Notes [5, 7, 18, 143]`)
- **Architecture Scope:** CloudHSM Cluster Security Group & Client SG Lockdown.
- **Search Keywords:** `Security Group, Ports 2223-2225, ENI, Client SG, Network Isolation`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_08_cloudhsm_hardware_authenticity_verify.py` (`Subject-01 -> Notes [8, 9, 24]`)
- **Architecture Scope:** Verify CloudHSM Hardware Authenticity & CSR Chain.
- **Search Keywords:** `Hardware Authenticity, CSR, AwsHardwareCertificate, ManufacturerHardwareCertificate`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_09_cloudhsm_cluster_init_trust_anchor.py` (`Subject-01 -> Notes [9, 10, 24, 143]`)
- **Architecture Scope:** Initialize CloudHSM Cluster with Signed Cluster Certificate.
- **Search Keywords:** `InitializeCluster, ClusterCertificate, TrustAnchor, Customer CA`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_10_cloudhsm_mtls_enforcement_guard.py` (`Subject-01 -> Notes [2, 10, 11, 24, 143]`)
- **Architecture Scope:** CloudHSM hsm2m.medium Mutual TLS (mTLS) Trust Anchor Guard.
- **Search Keywords:** `mTLS, Mutual TLS, hsm2m.medium, Trust Anchor, End-to-End Encryption`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_11_cloudhsm_quorum_m_of_n_policy.py` (`Subject-01 -> Notes [12, 13, 28, 30]`)
- **Architecture Scope:** CloudHSM M-of-N Quorum Authentication Policy Validator.
- **Search Keywords:** `Quorum Authentication, M-of-N, Admin Quorum, Crypto User, Multi-Party Approval`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_12_cloudhsm_key_durability_attribute_audit.py` (`Subject-01 -> Notes [14, 73, 102, 117]`)
- **Architecture Scope:** CloudHSM Key Attributes (Non-Extractable & Wrap-With-Trusted) Audit.
- **Search Keywords:** `CKA_EXTRACTABLE, CKA_WRAP_WITH_TRUSTED, CKA_TRUSTED, PKCS11, Key Policy`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_13_cloudhsm_pq_ml_dsa_algorithm_guard.py` (`Subject-01 -> Notes [16, 88, 128, 143]`)
- **Architecture Scope:** Post-Quantum ML-DSA & FIPS 140-3 Approved Algorithm Guard.
- **Search Keywords:** `ML-DSA, Post-Quantum, FIPS 140-3, Deprecation, 3DES, OpenSSL 3.5`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_14_cloudhsm_backup_retention_lock.py` (`Subject-01 -> Notes [19, 20, 143]`)
- **Architecture Scope:** CloudHSM Backup Retention Policy & Never-Expires Lock.
- **Search Keywords:** `ModifyBackupAttributes, NeverExpires, BackupRetentionPolicy, EPK, PBK`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_15_cloudhsm_cross_region_dr_backup.py` (`Subject-01 -> Notes [20, 21, 143]`)
- **Architecture Scope:** Cross-Region CloudHSM Disaster Recovery Backup Replication.
- **Search Keywords:** `CopyBackupToRegion, Disaster Recovery, Cross-Region, Backup Clone`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_16_cloudhsm_ram_backup_share_guard.py` (`Subject-01 -> Notes [20, 21, 143]`)
- **Architecture Scope:** Cross-Account CloudHSM Backup Sharing via AWS RAM.
- **Search Keywords:** `AWS RAM, Resource Share, Cross-Account Backup, Promote Backup, ARN`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_17_cloudhsm_ipv6_dualstack_iam_guard.py` (`Subject-01 -> Notes [18, 138, 143]`)
- **Architecture Scope:** CloudHSM Dual-Stack IPv6 Endpoint & IAM SourceIp Policy Audit.
- **Search Keywords:** `IPv6, Dual-Stack, aws:SourceIp, CIDR, Endpoint Compliance`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_18_cloudhsm_cloudwatch_health_alarms.py` (`Subject-01 -> Notes [139, 140, 148]`)
- **Architecture Scope:** CloudHSM CloudWatch Hardware Health & Key Quota Alarms.
- **Search Keywords:** `CloudWatch, HsmUnhealthy, HsmTemperature, KeyCount, Monitoring`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_19_cloudhsm_cloudtrail_audit_detector.py` (`Subject-01 -> Notes [141, 143, 148]`)
- **Architecture Scope:** CloudTrail Destructive CloudHSM API Event Detector.
- **Search Keywords:** `CloudTrail, DeleteCluster, DeleteBackup, DeleteHsm, EventBridge, SIEM`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.

### `code_20_cloudhsm_resource_tagging_cost_control.py` (`Subject-01 -> Notes [142, 145, 149]`)
- **Architecture Scope:** CloudHSM Mandatory Tagging & Idle Cluster Cost Control.
- **Search Keywords:** `TagResource, ListTags, Cost Optimization, Scale-to-Zero, Governance`
- **Account & Least-Privilege Guard:** Enforces `verify_account_lock()` against `EXPECTED_ACCOUNT_ID` before executing any AWS API call with scoped IAM permissions.
- **Kill-Switch & Teardown:** Execute `cleanup_resources()` in Python or revoke the scoped IAM policy/security group rule for immediate isolation.
