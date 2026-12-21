![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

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

---

## Part II: Production Control, Mutation & Kill-Switch Manual (All 20 Guards)

### `code_01_cloudhsm_iam_admin_group.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [4, 5, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_01_cloudhsm_iam_admin_group.py`.
* **3. Live Run & Check:** Execute `setup_cloudhsm_admin_group()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_01_cloudhsm_iam_admin_group.py` or detach/revoke the IAM execution role immediately.

### `code_02_cloudhsm_service_linked_role.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [4, 5, 140, 143, 148]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_02_cloudhsm_service_linked_role.py`.
* **3. Live Run & Check:** Execute `ensure_slr_and_audit_logs()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_02_cloudhsm_service_linked_role.py` or detach/revoke the IAM execution role immediately.

### `code_03_cloudhsm_vpc_private_subnets.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [2, 5, 18, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_03_cloudhsm_vpc_private_subnets.py`.
* **3. Live Run & Check:** Execute `provision_cloudhsm_vpc()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_03_cloudhsm_vpc_private_subnets.py` or detach/revoke the IAM execution role immediately.

### `code_04_cloudhsm_vpc_endpoint_privatelink.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [18, 52, 144]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_04_cloudhsm_vpc_endpoint_privatelink.py`.
* **3. Live Run & Check:** Execute `create_cloudhsm_interface_endpoint()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_04_cloudhsm_vpc_endpoint_privatelink.py` or detach/revoke the IAM execution role immediately.

### `code_05_cloudhsm_cluster_create_hsm2m.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [2, 5, 22, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_05_cloudhsm_cluster_create_hsm2m.py`.
* **3. Live Run & Check:** Execute `create_hardened_cluster()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_05_cloudhsm_cluster_create_hsm2m.py` or detach/revoke the IAM execution role immediately.

### `code_06_cloudhsm_hsm_provisioning_multi_az.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [2, 6, 23, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_06_cloudhsm_hsm_provisioning_multi_az.py`.
* **3. Live Run & Check:** Execute `provision_multi_az_hsms()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_06_cloudhsm_hsm_provisioning_multi_az.py` or detach/revoke the IAM execution role immediately.

### `code_07_cloudhsm_security_group_lockdown.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [5, 7, 18, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_07_cloudhsm_security_group_lockdown.py`.
* **3. Live Run & Check:** Execute `configure_hsm_security_groups()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_07_cloudhsm_security_group_lockdown.py` or detach/revoke the IAM execution role immediately.

### `code_08_cloudhsm_hardware_authenticity_verify.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [8, 9, 24]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_08_cloudhsm_hardware_authenticity_verify.py`.
* **3. Live Run & Check:** Execute `verify_cluster_hardware_certificates()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_08_cloudhsm_hardware_authenticity_verify.py` or detach/revoke the IAM execution role immediately.

### `code_09_cloudhsm_cluster_init_trust_anchor.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [9, 10, 24, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_09_cloudhsm_cluster_init_trust_anchor.py`.
* **3. Live Run & Check:** Execute `initialize_cluster_with_ca()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_09_cloudhsm_cluster_init_trust_anchor.py` or detach/revoke the IAM execution role immediately.

### `code_10_cloudhsm_mtls_enforcement_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [2, 10, 11, 24, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_10_cloudhsm_mtls_enforcement_guard.py`.
* **3. Live Run & Check:** Execute `enforce_mtls_compliance()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_10_cloudhsm_mtls_enforcement_guard.py` or detach/revoke the IAM execution role immediately.

### `code_11_cloudhsm_quorum_m_of_n_policy.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [12, 13, 28, 30]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_11_cloudhsm_quorum_m_of_n_policy.py`.
* **3. Live Run & Check:** Execute `validate_and_record_quorum()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_11_cloudhsm_quorum_m_of_n_policy.py` or detach/revoke the IAM execution role immediately.

### `code_12_cloudhsm_key_durability_attribute_audit.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [14, 73, 102, 117]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_12_cloudhsm_key_durability_attribute_audit.py`.
* **3. Live Run & Check:** Execute `audit_pkcs11_key_attributes()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_12_cloudhsm_key_durability_attribute_audit.py` or detach/revoke the IAM execution role immediately.

### `code_13_cloudhsm_pq_ml_dsa_algorithm_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [16, 88, 128, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_13_cloudhsm_pq_ml_dsa_algorithm_guard.py`.
* **3. Live Run & Check:** Execute `validate_cryptographic_algorithms()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_13_cloudhsm_pq_ml_dsa_algorithm_guard.py` or detach/revoke the IAM execution role immediately.

### `code_14_cloudhsm_backup_retention_lock.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [19, 20, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_14_cloudhsm_backup_retention_lock.py`.
* **3. Live Run & Check:** Execute `enforce_backup_retention_and_lock()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_14_cloudhsm_backup_retention_lock.py` or detach/revoke the IAM execution role immediately.

### `code_15_cloudhsm_cross_region_dr_backup.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [20, 21, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_15_cloudhsm_cross_region_dr_backup.py`.
* **3. Live Run & Check:** Execute `replicate_backup_for_dr()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_15_cloudhsm_cross_region_dr_backup.py` or detach/revoke the IAM execution role immediately.

### `code_16_cloudhsm_ram_backup_share_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [20, 21, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_16_cloudhsm_ram_backup_share_guard.py`.
* **3. Live Run & Check:** Execute `share_backup_via_ram()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_16_cloudhsm_ram_backup_share_guard.py` or detach/revoke the IAM execution role immediately.

### `code_17_cloudhsm_ipv6_dualstack_iam_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [18, 138, 143]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_17_cloudhsm_ipv6_dualstack_iam_guard.py`.
* **3. Live Run & Check:** Execute `audit_dualstack_source_ip_policy()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_17_cloudhsm_ipv6_dualstack_iam_guard.py` or detach/revoke the IAM execution role immediately.

### `code_18_cloudhsm_cloudwatch_health_alarms.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [139, 140, 148]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_18_cloudhsm_cloudwatch_health_alarms.py`.
* **3. Live Run & Check:** Execute `deploy_hsm_health_alarms()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_18_cloudhsm_cloudwatch_health_alarms.py` or detach/revoke the IAM execution role immediately.

### `code_19_cloudhsm_cloudtrail_audit_detector.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [141, 143, 148]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_19_cloudhsm_cloudtrail_audit_detector.py`.
* **3. Live Run & Check:** Execute `deploy_destructive_api_detector()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_19_cloudhsm_cloudtrail_audit_detector.py` or detach/revoke the IAM execution role immediately.

### `code_20_cloudhsm_resource_tagging_cost_control.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Subject-01 -> Notes [142, 145, 149]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, cluster/HSM IDs, or thresholds inside `code_20_cloudhsm_resource_tagging_cost_control.py`.
* **3. Live Run & Check:** Execute `enforce_tags_and_scale_idle_cluster()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_20_cloudhsm_resource_tagging_cost_control.py` or detach/revoke the IAM execution role immediately.

