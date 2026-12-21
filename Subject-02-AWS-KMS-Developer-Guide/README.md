![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02: AWS KMS Developer Guide — Architect X-Ray & Operations Manual
**Pillar:** Pillar-03 | **Owner:** MD SHAFIQUL ISLAM SHRABAN | **Status:** `HARDENED & VERIFIED: 100%`

---

## `code_01_symmetric_cmk_policy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 1, 2, 7, 8, 9, 37, 38`
* **Architect X-Ray:** Enforces Key Admin vs Key User separation and blocks lockout bypass.
* **Async Q&A:** Q1: Why omit kms:* from apps? A: Stops key deletion. Q2: Why keep root? A: Enables IAM delegation.
* **Operations & Kill-Switch:** Set EXPECTED_ACCOUNT_ID; cleanup_resources(key_id) schedules 7-day deletion.

## `code_02_envelope_encryption_data_key.py`
* **Linked Notes:** `Subject-02 -> Notes 1, 6, 7, 63, 102`
* **Architect X-Ray:** AES-256-GCM local envelope encryption with EncryptionContext AAD and bytearray zero-fill wipe.
* **Async Q&A:** Q1: Why wipe bytearray? A: Clears RAM secrets. Q2: Why EncryptionContext? A: Blocks tampering.
* **Operations & Kill-Switch:** Pass key_id and context_dict; cleanup_resources(bundle) clears memory.

## `code_03_vpc_endpoint_via_service_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 1, 2, 12, 20, 25, 26`
* **Architect X-Ray:** Locks KMS calls to private VPC Endpoints, kms:ViaService, and PrivateDnsEnabled.
* **Async Q&A:** Q1: Why PrivateDnsEnabled? A: Keeps traffic on private ENIs. Q2: ViaService vs SourceVpce? A: Service vs path.
* **Operations & Kill-Switch:** Set KMS_VPCE_ID; cleanup_resources(key_id) removes VPCE Deny.

## `code_04_org_rcp_data_perimeter_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 15, 27, 36`
* **Architect X-Ray:** Deploys AWS Org RCP enforcing aws:PrincipalOrgID and aws:SourceOrgID data perimeters.
* **Async Q&A:** Q1: Why IfExists? A: Allows direct calls lacking SourceOrgID. Q2: Why IsAWSService=false? A: Protects AWS services.
* **Operations & Kill-Switch:** Set EXPECTED_ORG_ID; cleanup_resources(policy_id) deletes RCP.

## `code_05_cross_account_ram_policy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [29, 30, 31, 31A, 35]`
* **Architect X-Ray:** Audits cross-account policies, protects AWS_RAM policy via kms:PolicyName, lists SHARED keys.
* **Async Q&A:** Q1: Why lock AWS_RAM policy? A: Prevents manual tampering. Q2: List shared keys? A: ResourceOwners=['SHARED'].
* **Operations & Kill-Switch:** Set TRUSTED_PARTNER_ACCOUNT; cleanup_resources(key_id) revokes partner.

## `code_06_scoped_grants_service_principal.py`
* **Linked Notes:** `Subject-02 -> Notes 16, 17, 19, 20, 23`
* **Architect X-Ray:** Creates idempotent KMS grants with GranteeServicePrincipal and SourceArn constraints.
* **Async Q&A:** Q1: Why ServicePrincipal? A: Binds grant to AWS service. Q2: Why SourceArn? A: Blocks confused deputy.
* **Operations & Kill-Switch:** Set DDB_TABLE_ARN; cleanup_resources(key_id) revokes grant.

## `code_07_encryption_context_subset_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 17, 18, 22, 23, 33`
* **Architect X-Ray:** Enforces exact EncryptionContext key sets before encryption and attaches Deny guardrails.
* **Async Q&A:** Q1: Why exact context keys? A: Stops cross-env replay. Q2: Missing context? A: Blocked pre-call.
* **Operations & Kill-Switch:** Pass required context keys; cleanup_resources(key_id) removes guard.

## `code_08_abac_tag_alias_access_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 24, 25, 28, 29, 78, 79, 80`
* **Architect X-Ray:** Enforces ABAC via aws:ResourceTag and kms:ResourceAliases; blocks reserved alias/aws/.
* **Async Q&A:** Q1: Why block alias/aws/? A: Reserved for AWS keys. Q2: Why restrict TagKeys? A: Prevents self-tagging.
* **Operations & Kill-Switch:** Tag Project=Alpha; cleanup_resources(key_id) deletes alias.

## `code_09_asymmetric_ecc_rsa_signing_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 6, 7, 25, 37, 39, 106`
* **Architect X-Ray:** Provisions ECC_NIST_P384 keys and enforces ECDSA_SHA_384 digest signing and verification.
* **Async Q&A:** Q1: Why sign digests? A: Bypasses 4096-byte raw limit. Q2: Why pin SigningAlgorithm? A: Stops downgrade.
* **Operations & Kill-Switch:** Call execute_security_guard(key_id); cleanup_resources(key_id) deletes key.

## `code_10_post_quantum_ml_kem_dsa_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 3, 21, 39, 65, 66, 110, 113`
* **Architect X-Ray:** Establishes quantum-resistant secrets using ML_KEM_1024 and ML_KEM_SHAKE_256 encapsulation.
* **Async Q&A:** Q1: Why ML-KEM-1024? A: Defeats quantum harvest-now-decrypt-later. Q2: KeyUsage? A: ENCAPSULATE_DECAPSULATE.
* **Operations & Kill-Switch:** Verify ML-KEM metadata; cleanup_resources(key_id) retires key.

## `code_11_hmac_mac_token_integrity_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 7, 24, 37, 40, 41, 113`
* **Architect X-Ray:** Generates and verifies stateless HMAC_SHA_512 tags inside FIPS-validated KMS boundaries.
* **Async Q&A:** Q1: Why KMS HMAC? A: Raw key never leaves HSM. Q2: KeySpec? A: HMAC_512.
* **Operations & Kill-Switch:** Use HMAC_512 KeySpec; cleanup_resources(key_id) schedules deletion.

## `code_12_multi_region_replica_governance.py`
* **Linked Notes:** `Subject-02 -> Notes 3, 24, 25, 31, 32, 41, 42`
* **Architect X-Ray:** Creates mrk-* Multi-Region keys and restricts replication strictly to approved DR regions.
* **Async Q&A:** Q1: Spot Multi-Region keys? A: Prefix mrk-. Q2: Why restrict ReplicaRegion? A: Stops unauthorized replication.
* **Operations & Kill-Switch:** Set REPLICA_REGION; cleanup_resources(key_id) schedules deletion.

## `code_13_multi_region_primary_failover.py`
* **Linked Notes:** `Subject-02 -> Notes 24, 32, 41, 42, 43`
* **Architect X-Ray:** Automates Multi-Region primary failover via UpdatePrimaryRegion with DR region locks.
* **Async Q&A:** Q1: Two primaries at once? A: No, atomic swap. Q2: Required state? A: Enabled.
* **Operations & Kill-Switch:** Set DR_REGION; cleanup_resources(key_id) manages lifecycle.

## `code_14_byok_wrap_import_material_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 21, 24, 43, 44, 45, 46, 47`
* **Architect X-Ray:** Creates Origin=EXTERNAL key shells and enforces RSA_4096 + RSA_AES_KEY_WRAP_SHA_256 import.
* **Async Q&A:** Q1: Why SHA-256 wrap? A: Replaces weak SHA-1 wrap. Q2: AWS BYOK backup? A: None, customer manages.
* **Operations & Kill-Switch:** Import wrapped key bytes; cleanup_resources(key_id) purges key.

## `code_15_byok_expiration_emergency_purge.py`
* **Linked Notes:** `Subject-02 -> Notes 22, 45, 47, 48, 49, 85`
* **Architect X-Ray:** Monitors BYOK ValidTo expiration buffers, detects PendingImport, enables instant key purge.
* **Async Q&A:** Q1: Purge speed? A: Instant cryptographic erasure. Q2: State after purge? A: PendingImport.
* **Operations & Kill-Switch:** Set MIN_EXPIRY_BUFFER_DAYS; cleanup_resources(key_id) purges key.

## `code_16_automatic_ondemand_key_rotation.py`
* **Linked Notes:** `Subject-02 -> Notes 24, 34, 59, 60, 61, 62`
* **Architect X-Ray:** Enforces 90-180 day automatic rotation, supports RotateKeyOnDemand, audits rotation history.
* **Async Q&A:** Q1: Re-encrypts old data? A: No, retains old backing keys. Q2: BYOK supported? A: AWS_KMS symmetric only.
* **Operations & Kill-Switch:** Set MAX_ROTATION_DAYS; cleanup_resources(key_id) retires key.

## `code_17_cloudhsm_custom_key_store_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 23, 50, 51, 52, 53, 54`
* **Architect X-Ray:** Validates AWS_CLOUDHSM custom key store connectivity, catches FAILED states, locks store ID.
* **Async Q&A:** Q1: Required SDK? A: Client SDK 5 (SDK 3 EOL Jan 2025). Q2: HSM crypto user? A: kmsuser.
* **Operations & Kill-Switch:** Set CUSTOM_KEY_STORE_ID; cleanup_resources(store_id) disconnects.

## `code_18_external_key_store_xks_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 23, 55, 56, 57, 58, 86`
* **Architect X-Ray:** Audits EXTERNAL_KEY_STORE proxy connectivity, enforcing private VPC_ENDPOINT_SERVICE & SigV4.
* **Async Q&A:** Q1: Why VPC_ENDPOINT_SERVICE? A: Keeps XKS off public internet. Q2: mTLS supported? A: Deprecated June 2026 for SigV4.
* **Operations & Kill-Switch:** Set XKS_STORE_ID; cleanup_resources(store_id) disconnects proxy.

## `code_19_nitro_enclave_tpm_attestation_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 2, 16, 20, 21, 90, 91, 92, 93`
* **Architect X-Ray:** Locks KMS Decrypt and GenerateDataKey to verified Nitro Enclave/TPM PCR0 SHA-384 hashes.
* **Async Q&A:** Q1: What is PCR0? A: Enclave image/kernel hash. Q2: Plaintext delivery? A: Encrypted to enclave key.
* **Operations & Kill-Switch:** Set 96-hex APPROVED_PCR0_HASH; cleanup_resources(key_id) cleans up.

## `code_20_idle_key_safe_deletion_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 49, 63, 64, 71, 72`
* **Architect X-Ray:** Enforces 30-day pending deletion window and safely disables idle CMKs prior to deletion.
* **Async Q&A:** Q1: Why disable first? A: Surfaces dependencies safely. Q2: Min AWS window? A: 7 days.
* **Operations & Kill-Switch:** Set SAFE_DELETION_DAYS=30; cleanup_resources(key_id) manages deletion.

## `code_21_cloudtrail_kms_tampering_alarm.py`
* **Linked Notes:** `Subject-02 -> Notes 67, 68, 69, 70, 71, 72`
* **Architect X-Ray:** Deploys CloudWatch metric filters and SNS alarms on ScheduleKeyDeletion, DisableKey, PutKeyPolicy.
* **Async Q&A:** Q1: Deletion events? A: ScheduleKeyDeletion & DisableKey. Q2: Why watch PutKeyPolicy? A: Catches backdoors.
* **Operations & Kill-Switch:** Set CLOUDTRAIL_LOG_GROUP & SECOPS_SNS_ARN; cleanup_resources().

## `code_22_cloudwatch_xks_latency_cert_guard.py`
* **Linked Notes:** `Subject-02 -> Notes 58, 73, 74, 75, 76, 86`
* **Architect X-Ray:** Monitors XksProxyLatency and XksProxyTlsCertificateDaysUntilExpiration to prevent XKS outages.
* **Async Q&A:** Q1: Why alert <=15d cert expiry? A: Expired TLS certs halt KMS calls. Q2: Latency limit? A: 250ms.
* **Operations & Kill-Switch:** Set XKS_STORE_ID & SECOPS_SNS_ARN; cleanup_resources().

---

## Part II: Production Control, Mutation & Kill-Switch Manual (All 22 Guards)

### `code_01_symmetric_cmk_policy_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [1, 2, 7, 8, 9, 37, 38]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `ADMIN_ROLE_ARN / USER_ROLE_ARN` inside `code_01_symmetric_cmk_policy_guard.py`.
* **3. Live Run & Check:** Execute `provision_hardened_symmetric_cmk()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id, alias_name)` in `code_01_symmetric_cmk_policy_guard.py` or detach/revoke the IAM execution role immediately.

### `code_02_envelope_encryption_data_key.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [1, 6, 7, 63, 102]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `EncryptionContext dictionary keys` inside `code_02_envelope_encryption_data_key.py`.
* **3. Live Run & Check:** Execute `envelope_encrypt_payload()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(bundle_dict)` in `code_02_envelope_encryption_data_key.py` or detach/revoke the IAM execution role immediately.

### `code_03_vpc_endpoint_via_service_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [1, 2, 12, 20, 25, 26]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `KMS_VPCE_ID / ALLOWED_SERVICE` inside `code_03_vpc_endpoint_via_service_guard.py`.
* **3. Live Run & Check:** Execute `enforce_vpce_tunnel_policy()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_03_vpc_endpoint_via_service_guard.py` or detach/revoke the IAM execution role immediately.

### `code_04_org_rcp_data_perimeter_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [15, 27, 36]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `EXPECTED_ORG_ID scope` inside `code_04_org_rcp_data_perimeter_guard.py`.
* **3. Live Run & Check:** Execute `deploy_kms_rcp_guardrail()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(policy_id, target_root_id)` in `code_04_org_rcp_data_perimeter_guard.py` or detach/revoke the IAM execution role immediately.

### `code_05_cross_account_ram_policy_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [29, 30, 31, 31A, 35]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `TRUSTED_PARTNER_ACCOUNT / AWS_RAM lock` inside `code_05_cross_account_ram_policy_guard.py`.
* **3. Live Run & Check:** Execute `audit_cross_account_and_shared_keys()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_05_cross_account_ram_policy_guard.py` or detach/revoke the IAM execution role immediately.

### `code_06_scoped_grants_service_principal.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [16, 17, 19, 20, 23]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `DDB_TABLE_ARN / SERVICE_PRINCIPAL` inside `code_06_scoped_grants_service_principal.py`.
* **3. Live Run & Check:** Execute `issue_idempotent_service_grant()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id, grant_id)` in `code_06_scoped_grants_service_principal.py` or detach/revoke the IAM execution role immediately.

### `code_07_encryption_context_subset_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [17, 18, 22, 23, 33]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `REQUIRED_CONTEXT_KEYS list` inside `code_07_encryption_context_subset_guard.py`.
* **3. Live Run & Check:** Execute `encrypt_with_verified_context()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_07_encryption_context_subset_guard.py` or detach/revoke the IAM execution role immediately.

### `code_08_abac_tag_alias_access_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [24, 25, 28, 29, 78, 79, 80]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `ALLOWED_ALIAS_PATTERN / Project tag` inside `code_08_abac_tag_alias_access_guard.py`.
* **3. Live Run & Check:** Execute `bind_abac_tags_and_alias()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id, alias_name)` in `code_08_abac_tag_alias_access_guard.py` or detach/revoke the IAM execution role immediately.

### `code_09_asymmetric_ecc_rsa_signing_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 6, 7, 25, 37, 39, 106]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `SIGN_ALGO (ECDSA_SHA_384)` inside `code_09_asymmetric_ecc_rsa_signing_guard.py`.
* **3. Live Run & Check:** Execute `provision_signing_key_and_sign()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_09_asymmetric_ecc_rsa_signing_guard.py` or detach/revoke the IAM execution role immediately.

### `code_10_post_quantum_ml_kem_dsa_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 3, 21, 39, 65, 66, 110, 113]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `PQ_KEM_SPEC (ML_KEM_1024)` inside `code_10_post_quantum_ml_kem_dsa_guard.py`.
* **3. Live Run & Check:** Execute `establish_post_quantum_secret()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_10_post_quantum_ml_kem_dsa_guard.py` or detach/revoke the IAM execution role immediately.

### `code_11_hmac_mac_token_integrity_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 7, 24, 37, 40, 41, 113]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `MAC_ALGO (HMAC_SHA_512)` inside `code_11_hmac_mac_token_integrity_guard.py`.
* **3. Live Run & Check:** Execute `generate_and_verify_hmac_token()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_11_hmac_mac_token_integrity_guard.py` or detach/revoke the IAM execution role immediately.

### `code_12_multi_region_replica_governance.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [3, 24, 25, 31, 32, 41, 42]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `APPROVED_REPLICA_REGIONS list` inside `code_12_multi_region_replica_governance.py`.
* **3. Live Run & Check:** Execute `create_and_replicate_mrk()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(primary_key_id, replica_key_id)` in `code_12_multi_region_replica_governance.py` or detach/revoke the IAM execution role immediately.

### `code_13_multi_region_primary_failover.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [24, 32, 41, 42, 43]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `DR_REGION failover target` inside `code_13_multi_region_primary_failover.py`.
* **3. Live Run & Check:** Execute `promote_replica_to_primary()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(mrk_key_id, original_region)` in `code_13_multi_region_primary_failover.py` or detach/revoke the IAM execution role immediately.

### `code_14_byok_wrap_import_material_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 21, 24, 43, 44, 45, 46, 47]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `WRAPPING_SPEC (RSA_4096) / valid_days` inside `code_14_byok_wrap_import_material_guard.py`.
* **3. Live Run & Check:** Execute `prepare_and_import_external_key()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_14_byok_wrap_import_material_guard.py` or detach/revoke the IAM execution role immediately.

### `code_15_byok_expiration_emergency_purge.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [22, 45, 47, 48, 49, 85]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `MIN_EXPIRY_BUFFER_DAYS threshold` inside `code_15_byok_expiration_emergency_purge.py`.
* **3. Live Run & Check:** Execute `audit_byok_expiration_window()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_15_byok_expiration_emergency_purge.py` or detach/revoke the IAM execution role immediately.

### `code_16_automatic_ondemand_key_rotation.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [24, 34, 59, 60, 61, 62]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `MAX_ROTATION_DAYS (90-180 days)` inside `code_16_automatic_ondemand_key_rotation.py`.
* **3. Live Run & Check:** Execute `enforce_rotation_and_audit_history()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_16_automatic_ondemand_key_rotation.py` or detach/revoke the IAM execution role immediately.

### `code_17_cloudhsm_custom_key_store_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 23, 50, 51, 52, 53, 54]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `CUSTOM_KEY_STORE_ID` inside `code_17_cloudhsm_custom_key_store_guard.py`.
* **3. Live Run & Check:** Execute `verify_and_connect_cloudhsm_store()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(store_id)` in `code_17_cloudhsm_custom_key_store_guard.py` or detach/revoke the IAM execution role immediately.

### `code_18_external_key_store_xks_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 23, 55, 56, 57, 58, 86]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `XKS_STORE_ID / VPC_ENDPOINT_SERVICE` inside `code_18_external_key_store_xks_guard.py`.
* **3. Live Run & Check:** Execute `audit_xks_proxy_security()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(store_id)` in `code_18_external_key_store_xks_guard.py` or detach/revoke the IAM execution role immediately.

### `code_19_nitro_enclave_tpm_attestation_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [2, 16, 20, 21, 90, 91, 92, 93]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `APPROVED_PCR0_HASH (96-hex SHA-384)` inside `code_19_nitro_enclave_tpm_attestation_guard.py`.
* **3. Live Run & Check:** Execute `enforce_nitro_pcr0_policy()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_19_nitro_enclave_tpm_attestation_guard.py` or detach/revoke the IAM execution role immediately.

### `code_20_idle_key_safe_deletion_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [49, 63, 64, 71, 72]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `SAFE_DELETION_DAYS (30 days)` inside `code_20_idle_key_safe_deletion_guard.py`.
* **3. Live Run & Check:** Execute `safely_disable_and_schedule_deletion()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources(key_id)` in `code_20_idle_key_safe_deletion_guard.py` or detach/revoke the IAM execution role immediately.

### `code_21_cloudtrail_kms_tampering_alarm.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [67, 68, 69, 70, 71, 72]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `CLOUDTRAIL_LOG_GROUP / SECOPS_SNS_ARN` inside `code_21_cloudtrail_kms_tampering_alarm.py`.
* **3. Live Run & Check:** Execute `deploy_kms_tampering_detector()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_21_cloudtrail_kms_tampering_alarm.py` or detach/revoke the IAM execution role immediately.

### `code_22_cloudwatch_xks_latency_cert_guard.py` — Control & Kill-Switch
* **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | Source: `Notes [58, 73, 74, 75, 76, 86]`.
* **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` or `XKS_STORE_ID / 15-day cert threshold` inside `code_22_cloudwatch_xks_latency_cert_guard.py`.
* **3. Live Run & Check:** Execute `deploy_xks_health_alarms()` after `verify_account_lock()` passes.
* **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_22_cloudwatch_xks_latency_cert_guard.py` or detach/revoke the IAM execution role immediately.

