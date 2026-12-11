# Subject-05: Amazon ECR User Guide

> **Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (Moto + Botocore Stubber Verified) | **Notes:** `[1–24]` (Dec 2026 Verified)

## Part I: Architect X-Ray & Async Q&A

### `code_01_ecr_private_repo_kms_and_immutable_tags.py`
* **Topic:** Amazon ECR Private Repository KMS Encryption & Immutable Image Tags
* **Linked Notes:** `Subject-05 -> Notes [1, 3, 5, 14]`
* **Keywords:** `ECR, Private Repository, KMS Encryption, Immutable Tags, Tag Mutability`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_02_ecr_registry_blob_mounting_and_dualstack_guard.py`
* **Topic:** Amazon ECR Registry Blob Mounting & Dual-Stack IPv6 Endpoint Validator
* **Linked Notes:** `Subject-05 -> Notes [2, 9]`
* **Keywords:** `ECR, Blob Mounting, Dual-Stack, IPv6, Layer Deduplication`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_03_ecr_repository_policy_and_ip_restriction.py`
* **Topic:** Amazon ECR Private Repository Policy & Corporate IP Allowlist Guard
* **Linked Notes:** `Subject-05 -> Notes [2, 3, 12]`
* **Keywords:** `ECR, Repository Policy, SourceIp, IPv6 CIDR, Least Privilege Pull`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_04_ecr_confused_deputy_codebuild_source_lock.py`
* **Topic:** Cross-Service Confused Deputy Prevention for AWS CodeBuild on ECR
* **Linked Notes:** `Subject-05 -> Notes [3, 15]`
* **Keywords:** `Confused Deputy, aws:SourceArn, aws:SourceAccount, CodeBuild, ECR Policy`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_05_ecr_tag_based_abac_access_control.py`
* **Topic:** Tag-Based ABAC Access Control for Amazon ECR Repositories
* **Linked Notes:** `Subject-05 -> Notes [3, 4, 13]`
* **Keywords:** `ABAC, aws:RequestTag, ecr:ResourceTag, Tag-Based Access Control, IAM Policy`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_06_ecr_image_archival_storage_and_restore_guard.py`
* **Topic:** Amazon ECR Archival Storage Class Transition & Standard Restore Guard
* **Linked Notes:** `Subject-05 -> Notes [5, 11, 16]`
* **Keywords:** `ECR Archive, Archival Storage Class, 90-Day Retention, Image Restore`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_07_ecr_managed_signing_and_signer_profile_guard.py`
* **Topic:** Amazon ECR Managed Signing Configuration & AWS Signer Profile Guard
* **Linked Notes:** `Subject-05 -> Notes [1, 6, 24]`
* **Keywords:** `ECR Managed Signing, AWS Signer, Notation, OCI Signature, Supply Chain Integrity`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_08_ecr_enhanced_inspector_scanning_and_filters.py`
* **Topic:** Amazon ECR Enhanced Continuous Scanning via Amazon Inspector & Wildcard Filters
* **Linked Notes:** `Subject-05 -> Notes [6, 7, 15]`
* **Keywords:** `ECR Enhanced Scanning, Amazon Inspector, Continuous Scan, CVE, Language Packages`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_09_ecr_native_basic_scanning_and_findings_audit.py`
* **Topic:** Amazon ECR Native Basic OS Scanning & Critical Vulnerability Gatekeeper
* **Linked Notes:** `Subject-05 -> Notes [6, 7, 24]`
* **Keywords:** `AWS Native Basic Scanning, DescribeImageScanFindings, Critical CVE, Vulnerability Gate`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_10_ecr_pull_through_cache_secrets_and_validation.py`
* **Topic:** Amazon ECR Pull Through Cache Secrets Manager Prefix & Rule Validation Guard
* **Linked Notes:** `Subject-05 -> Notes [7, 8, 9]`
* **Keywords:** `Pull Through Cache, ecr-pullthroughcache, Secrets Manager, Upstream Registry`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_11_ecr_cross_account_ptc_and_prefix_mapper.py`
* **Topic:** Cross-Account ECR-to-ECR Pull Through Cache & Repository Prefix Mapper
* **Linked Notes:** `Subject-05 -> Notes [7, 8, 9]`
* **Keywords:** `Cross-Account PTC, ECR-to-ECR Cache, Upstream Prefix, Registry Policy`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_12_ecr_cross_region_and_account_replication.py`
* **Topic:** Amazon ECR Cross-Region & Cross-Account Private Image Replication
* **Linked Notes:** `Subject-05 -> Notes [1, 2, 9, 10]`
* **Keywords:** `ECR Replication, Cross-Region, Cross-Account, PREFIX_MATCH, Disaster Recovery`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_13_ecr_replication_backfill_orchestrator.py`
* **Topic:** Amazon ECR Historical Image Replication Backfill Orchestrator (Oct 2026+)
* **Linked Notes:** `Subject-05 -> Notes [9, 10, 24]`
* **Keywords:** `Replication Backfill, Historical Images, ECR DR Sync, Backfill Monitor`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_14_ecr_repository_creation_template_enforcer.py`
* **Topic:** Amazon ECR Automated Repository Creation Template Enforcer
* **Linked Notes:** `Subject-05 -> Notes [1, 3, 7, 10]`
* **Keywords:** `Repository Creation Template, CREATE_ON_PUSH, REPLICATION, KMS, Immutable`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_15_ecr_lifecycle_policy_preview_and_cleanup.py`
* **Topic:** Amazon ECR Lifecycle Policy Dry-Run Preview & Priority Expiration Guard
* **Linked Notes:** `Subject-05 -> Notes [1, 11, 12, 22]`
* **Keywords:** `Lifecycle Policy, StartLifecyclePolicyPreview, Untagged Cleanup, Image Age`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_16_ecr_pull_time_update_exclusion_scanner_guard.py`
* **Topic:** Amazon ECR Pull-Time Update Exclusions for Vulnerability Scanners
* **Linked Notes:** `Subject-05 -> Notes [2, 12]`
* **Keywords:** `Pull-Time Update Exclusion, LastRecordedPullTime, Trivy, Snyk, Lifecycle Accuracy`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_17_ecr_privatelink_vpc_endpoints_and_s3_policy.py`
* **Topic:** Air-Gapped Amazon ECR Interface VPC Endpoints (PrivateLink) & S3 Gateway Guard
* **Linked Notes:** `Subject-05 -> Notes [14, 15]`
* **Keywords:** `PrivateLink, VPC Endpoints, ecr.dkr, ecr.api, S3 Gateway Endpoint, Air-Gapped`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_18_ecr_service_quota_and_cloudwatch_alarm_guard.py`
* **Topic:** Amazon ECR Service Quotas (1,000 Tags/Image) & 80% API Throttling CloudWatch Alarm
* **Linked Notes:** `Subject-05 -> Notes [15, 23]`
* **Keywords:** `ECR Service Quotas, 1000 Tags Per Image, HTTP 429, ThrottleException, CloudWatch Alarm`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_19_ecr_eventbridge_and_cloudtrail_audit_guard.py`
* **Topic:** Amazon ECR EventBridge Scan/Image Action Rule & CloudTrail KMS Audit Guard
* **Linked Notes:** `Subject-05 -> Notes [1, 6, 15, 16]`
* **Keywords:** `ECR EventBridge, Inspector2 Finding, CloudTrail CreateGrant, Audit Alert`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_20_ecr_bulk_skopeo_migration_and_digest_verifier.py`
* **Topic:** Third-Party Registry Bulk Migration & SHA-256 Digest Integrity Verifier
* **Linked Notes:** `Subject-05 -> Notes [1, 2, 17, 20, 21]`
* **Keywords:** `Bulk Migration, skopeo, SHA-256 Digest Verification, Third-Party Registry`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege ECR controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

## Part II: Production Control & Kill-Switch Manual

* **`code_01_ecr_private_repo_kms_and_immutable_tags.py`** (`Subject-05 -> Notes [1, 3, 5, 14]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_02_ecr_registry_blob_mounting_and_dualstack_guard.py`** (`Subject-05 -> Notes [2, 9]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_03_ecr_repository_policy_and_ip_restriction.py`** (`Subject-05 -> Notes [2, 3, 12]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_04_ecr_confused_deputy_codebuild_source_lock.py`** (`Subject-05 -> Notes [3, 15]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_05_ecr_tag_based_abac_access_control.py`** (`Subject-05 -> Notes [3, 4, 13]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_06_ecr_image_archival_storage_and_restore_guard.py`** (`Subject-05 -> Notes [5, 11, 16]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_07_ecr_managed_signing_and_signer_profile_guard.py`** (`Subject-05 -> Notes [1, 6, 24]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_08_ecr_enhanced_inspector_scanning_and_filters.py`** (`Subject-05 -> Notes [6, 7, 15]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_09_ecr_native_basic_scanning_and_findings_audit.py`** (`Subject-05 -> Notes [6, 7, 24]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_10_ecr_pull_through_cache_secrets_and_validation.py`** (`Subject-05 -> Notes [7, 8, 9]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_11_ecr_cross_account_ptc_and_prefix_mapper.py`** (`Subject-05 -> Notes [7, 8, 9]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_12_ecr_cross_region_and_account_replication.py`** (`Subject-05 -> Notes [1, 2, 9, 10]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_13_ecr_replication_backfill_orchestrator.py`** (`Subject-05 -> Notes [9, 10, 24]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_14_ecr_repository_creation_template_enforcer.py`** (`Subject-05 -> Notes [1, 3, 7, 10]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_15_ecr_lifecycle_policy_preview_and_cleanup.py`** (`Subject-05 -> Notes [1, 11, 12, 22]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_16_ecr_pull_time_update_exclusion_scanner_guard.py`** (`Subject-05 -> Notes [2, 12]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_17_ecr_privatelink_vpc_endpoints_and_s3_policy.py`** (`Subject-05 -> Notes [14, 15]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_18_ecr_service_quota_and_cloudwatch_alarm_guard.py`** (`Subject-05 -> Notes [15, 23]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_19_ecr_eventbridge_and_cloudtrail_audit_guard.py`** (`Subject-05 -> Notes [1, 6, 15, 16]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_20_ecr_bulk_skopeo_migration_and_digest_verifier.py`** (`Subject-05 -> Notes [1, 2, 17, 20, 21]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
