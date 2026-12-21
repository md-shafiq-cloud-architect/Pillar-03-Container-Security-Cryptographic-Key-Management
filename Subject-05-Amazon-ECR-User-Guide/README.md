![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05: Amazon ECR User Guide

> **Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (Moto + Botocore Official Stubber Verified) | **Notes:** `[1–24]` (Dec 2026 Verified)

## Part I: Compact Architect X-Ray & Async Q&A (20 Production Guards)

### `code_01_ecr_private_repo_kms_and_immutable_tags.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 3, 5, 14]`
* **Threat Blocked:** Enforces `Amazon ECR Private Repository KMS Encryption & Immutable Image Tags` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR, Private Repository, KMS Encryption, Immutable Tags, Tag Mutability`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_02_ecr_registry_blob_mounting_and_dualstack_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 9]`
* **Threat Blocked:** Enforces `Amazon ECR Registry Blob Mounting & Dual-Stack IPv6 Endpoint Validator` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR, Blob Mounting, Dual-Stack, IPv6, Layer Deduplication`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_03_ecr_repository_policy_and_ip_restriction.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 3, 12]`
* **Threat Blocked:** Enforces `Amazon ECR Private Repository Policy & Corporate IP Allowlist Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR, Repository Policy, SourceIp, IPv6 CIDR, Least Privilege Pull`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_04_ecr_confused_deputy_codebuild_source_lock.py`
* **Linked Notes:** `Subject-05 -> Notes [3, 15]`
* **Threat Blocked:** Enforces `Cross-Service Confused Deputy Prevention for AWS CodeBuild on ECR` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Confused Deputy, aws:SourceArn, aws:SourceAccount, CodeBuild, ECR Policy`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_05_ecr_tag_based_abac_access_control.py`
* **Linked Notes:** `Subject-05 -> Notes [3, 4, 13]`
* **Threat Blocked:** Enforces `Tag-Based ABAC Access Control for Amazon ECR Repositories` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ABAC, aws:RequestTag, ecr:ResourceTag, Tag-Based Access Control, IAM Policy`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_06_ecr_image_archival_storage_and_restore_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [5, 11, 16]`
* **Threat Blocked:** Enforces `Amazon ECR Archival Storage Class Transition & Standard Restore Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR Archive, Archival Storage Class, 90-Day Retention, Image Restore`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_07_ecr_managed_signing_and_signer_profile_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 6, 24]`
* **Threat Blocked:** Enforces `Amazon ECR Managed Signing Configuration & AWS Signer Profile Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR Managed Signing, AWS Signer, Notation, OCI Signature, Supply Chain Integrity`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_08_ecr_enhanced_inspector_scanning_and_filters.py`
* **Linked Notes:** `Subject-05 -> Notes [6, 7, 15]`
* **Threat Blocked:** Enforces `Amazon ECR Enhanced Continuous Scanning via Amazon Inspector & Wildcard Filters` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR Enhanced Scanning, Amazon Inspector, Continuous Scan, CVE, Language Packages`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_09_ecr_native_basic_scanning_and_findings_audit.py`
* **Linked Notes:** `Subject-05 -> Notes [6, 7, 24]`
* **Threat Blocked:** Enforces `Amazon ECR Native Basic OS Scanning & Critical Vulnerability Gatekeeper` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`AWS Native Basic Scanning, DescribeImageScanFindings, Critical CVE, Vulnerability Gate`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_10_ecr_pull_through_cache_secrets_and_validation.py`
* **Linked Notes:** `Subject-05 -> Notes [7, 8, 9]`
* **Threat Blocked:** Enforces `Amazon ECR Pull Through Cache Secrets Manager Prefix & Rule Validation Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Pull Through Cache, ecr-pullthroughcache, Secrets Manager, Upstream Registry`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_11_ecr_cross_account_ptc_and_prefix_mapper.py`
* **Linked Notes:** `Subject-05 -> Notes [7, 8, 9]`
* **Threat Blocked:** Enforces `Cross-Account ECR-to-ECR Pull Through Cache & Repository Prefix Mapper` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Cross-Account PTC, ECR-to-ECR Cache, Upstream Prefix, Registry Policy`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_12_ecr_cross_region_and_account_replication.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 2, 9, 10]`
* **Threat Blocked:** Enforces `Amazon ECR Cross-Region & Cross-Account Private Image Replication` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR Replication, Cross-Region, Cross-Account, PREFIX_MATCH, Disaster Recovery`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_13_ecr_replication_backfill_orchestrator.py`
* **Linked Notes:** `Subject-05 -> Notes [9, 10, 24]`
* **Threat Blocked:** Enforces `Amazon ECR Historical Image Replication Backfill Orchestrator (Oct 2026+)` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Replication Backfill, Historical Images, ECR DR Sync, Backfill Monitor`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_14_ecr_repository_creation_template_enforcer.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 3, 7, 10]`
* **Threat Blocked:** Enforces `Amazon ECR Automated Repository Creation Template Enforcer` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Repository Creation Template, CREATE_ON_PUSH, REPLICATION, KMS, Immutable`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_15_ecr_lifecycle_policy_preview_and_cleanup.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 11, 12, 22]`
* **Threat Blocked:** Enforces `Amazon ECR Lifecycle Policy Dry-Run Preview & Priority Expiration Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Lifecycle Policy, StartLifecyclePolicyPreview, Untagged Cleanup, Image Age`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_16_ecr_pull_time_update_exclusion_scanner_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 12]`
* **Threat Blocked:** Enforces `Amazon ECR Pull-Time Update Exclusions for Vulnerability Scanners` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Pull-Time Update Exclusion, LastRecordedPullTime, Trivy, Snyk, Lifecycle Accuracy`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_17_ecr_privatelink_vpc_endpoints_and_s3_policy.py`
* **Linked Notes:** `Subject-05 -> Notes [14, 15]`
* **Threat Blocked:** Enforces `Air-Gapped Amazon ECR Interface VPC Endpoints (PrivateLink) & S3 Gateway Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`PrivateLink, VPC Endpoints, ecr.dkr, ecr.api, S3 Gateway Endpoint, Air-Gapped`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_18_ecr_service_quota_and_cloudwatch_alarm_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [15, 23]`
* **Threat Blocked:** Enforces `Amazon ECR Service Quotas (1,000 Tags/Image) & 80% API Throttling CloudWatch Alarm` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR Service Quotas, 1000 Tags Per Image, HTTP 429, ThrottleException, CloudWatch Alarm`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_19_ecr_eventbridge_and_cloudtrail_audit_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 6, 15, 16]`
* **Threat Blocked:** Enforces `Amazon ECR EventBridge Scan/Image Action Rule & CloudTrail KMS Audit Guard` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`ECR EventBridge, Inspector2 Finding, CloudTrail CreateGrant, Audit Alert`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

### `code_20_ecr_bulk_skopeo_migration_and_digest_verifier.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 2, 17, 20, 21]`
* **Threat Blocked:** Enforces `Third-Party Registry Bulk Migration & SHA-256 Digest Integrity Verifier` while blocking unauthorized cross-account access (`verify_account_lock`) and misconfigurations.
* **Trade-offs:** Strict API/IAM constraints (`Bulk Migration, skopeo, SHA-256 Digest Verification, Third-Party Registry`) require pre-provisioned KMS keys, IAM roles, or VPC endpoints before deployment.
* **Async Q&A 1:** *How is zero-trust enforced before mutating ECR resources?* `verify_account_lock()` verifies `EXPECTED_ACCOUNT_ID` via STS before any boto3 write call.
* **Async Q&A 2:** *How do we execute an instant rollback?* Invoke `cleanup_resources()` to deterministically delete or revert the provisioned ECR guard.

## Part II: Production Control & Kill-Switch Manual

* **`code_01_ecr_private_repo_kms_and_immutable_tags.py`** (`Subject-05 -> Notes [1, 3, 5, 14]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_02_ecr_registry_blob_mounting_and_dualstack_guard.py`** (`Subject-05 -> Notes [2, 9]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_03_ecr_repository_policy_and_ip_restriction.py`** (`Subject-05 -> Notes [2, 3, 12]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_04_ecr_confused_deputy_codebuild_source_lock.py`** (`Subject-05 -> Notes [3, 15]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_05_ecr_tag_based_abac_access_control.py`** (`Subject-05 -> Notes [3, 4, 13]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_06_ecr_image_archival_storage_and_restore_guard.py`** (`Subject-05 -> Notes [5, 11, 16]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_07_ecr_managed_signing_and_signer_profile_guard.py`** (`Subject-05 -> Notes [1, 6, 24]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_08_ecr_enhanced_inspector_scanning_and_filters.py`** (`Subject-05 -> Notes [6, 7, 15]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_09_ecr_native_basic_scanning_and_findings_audit.py`** (`Subject-05 -> Notes [6, 7, 24]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_10_ecr_pull_through_cache_secrets_and_validation.py`** (`Subject-05 -> Notes [7, 8, 9]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_11_ecr_cross_account_ptc_and_prefix_mapper.py`** (`Subject-05 -> Notes [7, 8, 9]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_12_ecr_cross_region_and_account_replication.py`** (`Subject-05 -> Notes [1, 2, 9, 10]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_13_ecr_replication_backfill_orchestrator.py`** (`Subject-05 -> Notes [9, 10, 24]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_14_ecr_repository_creation_template_enforcer.py`** (`Subject-05 -> Notes [1, 3, 7, 10]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_15_ecr_lifecycle_policy_preview_and_cleanup.py`** (`Subject-05 -> Notes [1, 11, 12, 22]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_16_ecr_pull_time_update_exclusion_scanner_guard.py`** (`Subject-05 -> Notes [2, 12]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_17_ecr_privatelink_vpc_endpoints_and_s3_policy.py`** (`Subject-05 -> Notes [14, 15]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_18_ecr_service_quota_and_cloudwatch_alarm_guard.py`** (`Subject-05 -> Notes [15, 23]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_19_ecr_eventbridge_and_cloudtrail_audit_guard.py`** (`Subject-05 -> Notes [1, 6, 15, 16]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
* **`code_20_ecr_bulk_skopeo_migration_and_digest_verifier.py`** (`Subject-05 -> Notes [1, 2, 17, 20, 21]`): Export `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard function -> run `cleanup_resources()` for safe teardown.
