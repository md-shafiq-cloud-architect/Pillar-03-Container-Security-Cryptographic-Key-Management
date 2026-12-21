![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03: Amazon ECS Best Practices Guide

**Pillar:** Pillar 3 — Container Security & Cryptographic Key Management  
**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Verification:** `HARDENED & VERIFIED: 100% (20/20 ATTACK GATES) | VULNERABLE / FAILED: 0`

## Part I: Architect X-Ray & Async Engineering Q&A

### `code_01_ecr_immutable_kms_guard.py` — Amazon ECR Immutable Image Tags & KMS CMK Encryption Enforcer
* **Linked Notes:** `Subject-03 -> Notes [1, 10]`
* **Architect X-Ray:** Enforces Amazon ECR Immutable Image Tags & KMS CMK Encryption Enforcer under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_01_ecr_immutable_kms_guard.py` block?* Misconfigurations or runtime violations across ECR, Immutable Tags, KMS CMK, Container Registry, Encryption at Rest.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_02_ecr_vulnerability_gatekeeper.py` — Amazon ECR Image Vulnerability Scan & High/Critical Severity Gatekeeper
* **Linked Notes:** `Subject-03 -> Notes [1, 10]`
* **Architect X-Ray:** Enforces Amazon ECR Image Vulnerability Scan & High/Critical Severity Gatekeeper under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_02_ecr_vulnerability_gatekeeper.py` block?* Misconfigurations or runtime violations across ECR Scan, Amazon Inspector, Clair, Vulnerability Gate, CVE Blocker.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_03_task_iam_least_privilege_guard.py` — ECS Task Definition Least-Privilege IAM Role & Single-Purpose Auditor
* **Linked Notes:** `Subject-03 -> Notes [1, 8]`
* **Architect X-Ray:** Enforces ECS Task Definition Least-Privilege IAM Role & Single-Purpose Auditor under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_03_task_iam_least_privilege_guard.py` block?* Misconfigurations or runtime violations across Task Role, Execution Role, IAM Least Privilege, Wildcard Blocker, Task Family.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_04_service_awsvpc_tagging_guard.py` — ECS Service awsvpc Network Mode & Managed Tag Propagation Guard
* **Linked Notes:** `Subject-03 -> Notes [1, 2, 3]`
* **Architect X-Ray:** Enforces ECS Service awsvpc Network Mode & Managed Tag Propagation Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_04_service_awsvpc_tagging_guard.py` block?* Misconfigurations or runtime violations across awsvpc, Security Group Isolation, Managed Tags, Tag Propagation, Cost Allocation.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_05_vpc_privatelink_isolator.py` — Private Subnet & AWS PrivateLink VPC Endpoint Isolator for ECR and Logs
* **Linked Notes:** `Subject-03 -> Notes [2, 3, 9]`
* **Architect X-Ray:** Enforces Private Subnet & AWS PrivateLink VPC Endpoint Isolator for ECR and Logs under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_05_vpc_privatelink_isolator.py` block?* Misconfigurations or runtime violations across PrivateLink, VPC Endpoint, Private Subnet, PrincipalOrgID, Zero Internet Egress.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_06_alb_tls_waf_guard.py` — Application Load Balancer HTTPS/TLS Listener & AWS WAF Association Enforcer
* **Linked Notes:** `Subject-03 -> Notes [2, 8]`
* **Architect X-Ray:** Enforces Application Load Balancer HTTPS/TLS Listener & AWS WAF Association Enforcer under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_06_alb_tls_waf_guard.py` block?* Misconfigurations or runtime violations across ALB, HTTPS, TLS 1.3, ACM Certificate, AWS WAF, HTTP Redirect.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_07_service_connect_mtls_guard.py` — Native ECS Service Connect mTLS Enforcer & Retired App Mesh Blocker
* **Linked Notes:** `Subject-03 -> Notes [3, 8, 9]`
* **Architect X-Ray:** Enforces Native ECS Service Connect mTLS Enforcer & Retired App Mesh Blocker under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_07_service_connect_mtls_guard.py` block?* Misconfigurations or runtime violations across Service Connect, mTLS, TLS Encryption, App Mesh Deprecation, Service Mesh.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_08_imds_blocker_flowlogs_guard.py` — EC2 Container Metadata (IMDS) Blocker & VPC Flow Logs Enforcer
* **Linked Notes:** `Subject-03 -> Notes [3, 8, 9]`
* **Architect X-Ray:** Enforces EC2 Container Metadata (IMDS) Blocker & VPC Flow Logs Enforcer under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_08_imds_blocker_flowlogs_guard.py` block?* Misconfigurations or runtime violations across ECS_AWSVPC_BLOCK_IMDS, IMDSv2, VPC Flow Logs, Credential Theft Prevention.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_09_task_limits_sigterm_guard.py` — ECS Task CPU/Memory Hard Limits & SIGTERM StopTimeout Enforcer
* **Linked Notes:** `Subject-03 -> Notes [1, 4, 6, 10]`
* **Architect X-Ray:** Enforces ECS Task CPU/Memory Hard Limits & SIGTERM StopTimeout Enforcer under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_09_task_limits_sigterm_guard.py` block?* Misconfigurations or runtime violations across CPU Limit, Memory Limit, OOM Prevention, SIGTERM, StopTimeout, Graceful Shutdown.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_10_autoscaling_headroom_guard.py` — ECS Service Application Auto Scaling Target Tracking & Headroom Guard
* **Linked Notes:** `Subject-03 -> Notes [4, 7]`
* **Architect X-Ray:** Enforces ECS Service Application Auto Scaling Target Tracking & Headroom Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_10_autoscaling_headroom_guard.py` block?* Misconfigurations or runtime violations across Application Auto Scaling, Target Tracking, Headroom, CPU Utilization, Capacity.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_11_multi_az_spot_capacity_guard.py` — Multi-AZ High Availability & Fargate/EC2 Spot Capacity Provider Strategy Guard
* **Linked Notes:** `Subject-03 -> Notes [4, 5]`
* **Architect X-Ray:** Enforces Multi-AZ High Availability & Fargate/EC2 Spot Capacity Provider Strategy Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_11_multi_az_spot_capacity_guard.py` block?* Misconfigurations or runtime violations across Multi-AZ, Capacity Provider, FARGATE_SPOT, Base Capacity, Spare Capacity.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_12_rolling_deployment_draining_tuner.py` — Zero-Downtime ECS Rolling Deployment & ALB Connection Draining Tuner
* **Linked Notes:** `Subject-03 -> Notes [6, 7]`
* **Architect X-Ray:** Enforces Zero-Downtime ECS Rolling Deployment & ALB Connection Draining Tuner under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_12_rolling_deployment_draining_tuner.py` block?* Misconfigurations or runtime violations across Rolling Deployment, minimumHealthyPercent, maximumPercent, Deregistration Delay, Circuit Breaker.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_13_efs_tls_access_point_guard.py` — Amazon EFS Encryption-in-Transit (TLS) & POSIX Access Point Enforcer
* **Linked Notes:** `Subject-03 -> Notes [5]`
* **Architect X-Ray:** Enforces Amazon EFS Encryption-in-Transit (TLS) & POSIX Access Point Enforcer under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_13_efs_tls_access_point_guard.py` block?* Misconfigurations or runtime violations across Amazon EFS, TransitEncryption, Access Point, POSIX UID, Persistent Storage.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_14_ebs_az_pinning_backup_guard.py` — Amazon EBS Volume Single-AZ Placement Pinning & Snapshot Backup Guard
* **Linked Notes:** `Subject-03 -> Notes [5, 6]`
* **Architect X-Ray:** Enforces Amazon EBS Volume Single-AZ Placement Pinning & Snapshot Backup Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_14_ebs_az_pinning_backup_guard.py` block?* Misconfigurations or runtime violations across Amazon EBS, Availability Zone Pinning, Placement Constraint, EBS Encryption, Snapshot.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_15_fsx_windows_smb_guard.py` — FSx for Windows File Server SMB Encryption & Secrets Manager Credential Binder
* **Linked Notes:** `Subject-03 -> Notes [6]`
* **Architect X-Ray:** Enforces FSx for Windows File Server SMB Encryption & Secrets Manager Credential Binder under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_15_fsx_windows_smb_guard.py` block?* Misconfigurations or runtime violations across FSx Windows, SMB Encryption, Windows ACL, Secrets Manager, Active Directory.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_16_api_throttling_quota_guard.py` — ECS API Throttling EventBridge Monitor & CloudWatch Quota Alarm
* **Linked Notes:** `Subject-03 -> Notes [7]`
* **Architect X-Ray:** Enforces ECS API Throttling EventBridge Monitor & CloudWatch Quota Alarm under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_16_api_throttling_quota_guard.py` block?* Misconfigurations or runtime violations across ECS_OPERATION_THROTTLED, EventBridge, API Throttling, Service Quotas, CallCount.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_17_dynamic_secrets_zero_plaintext_guard.py` — Dynamic Secrets Manager Injection & Zero Plaintext Env Vars Guard
* **Linked Notes:** `Subject-03 -> Notes [8, 9]`
* **Architect X-Ray:** Enforces Dynamic Secrets Manager Injection & Zero Plaintext Env Vars Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_17_dynamic_secrets_zero_plaintext_guard.py` block?* Misconfigurations or runtime violations across Secrets Manager, Parameter Store, Zero Plaintext, Dynamic Rotation, Credential Leak.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_18_nonroot_readonly_fs_guard.py` — Container Non-Root User & Read-Only Root Filesystem Hardening Guard
* **Linked Notes:** `Subject-03 -> Notes [10]`
* **Architect X-Ray:** Enforces Container Non-Root User & Read-Only Root Filesystem Hardening Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_18_nonroot_readonly_fs_guard.py` block?* Misconfigurations or runtime violations across Non-Root User, readonlyRootFilesystem, UID 1000, Container Hardening, CIS Benchmark.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_19_privileged_capabilities_guard.py` — Privileged Container Blocker & Linux Kernel Capabilities Dropper
* **Linked Notes:** `Subject-03 -> Notes [9, 10]`
* **Architect X-Ray:** Enforces Privileged Container Blocker & Linux Kernel Capabilities Dropper under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_19_privileged_capabilities_guard.py` block?* Misconfigurations or runtime violations across Privileged Mode, Linux Capabilities, DROP ALL, Kernel Hardening, CIS ECS.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

### `code_20_fargate_kms_firelens_guard.py` — Fargate Ephemeral Storage KMS CMK Encryption & FireLens Log Router Guard
* **Linked Notes:** `Subject-03 -> Notes [1, 9, 10]`
* **Architect X-Ray:** Enforces Fargate Ephemeral Storage KMS CMK Encryption & FireLens Log Router Guard under AWS ECS Best Practices with account lock (`verify_account_lock`), least-privilege IAM policy, and reverse-order `cleanup_resources()`.
* **Async Q&A 1:** *What threat does `code_20_fargate_kms_firelens_guard.py` block?* Misconfigurations or runtime violations across Fargate Ephemeral Storage, KMS CMK, FireLens, Fluent Bit, awsfirelens, Log Routing.
* **Async Q&A 2:** *How do you safely roll back changes?* Invoke `cleanup_resources()` with the target resource identifier.

---

## Part II: Production Control & Kill-Switch Manual

* **`code_01_ecr_immutable_kms_guard.py` (`Notes [1, 10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Amazon ECR Immutable Image Tags & KMS CMK Encryption Enforcer, and run `cleanup_resources()` for instant teardown.
* **`code_02_ecr_vulnerability_gatekeeper.py` (`Notes [1, 10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Amazon ECR Image Vulnerability Scan & High/Critical Severity Gatekeeper, and run `cleanup_resources()` for instant teardown.
* **`code_03_task_iam_least_privilege_guard.py` (`Notes [1, 8]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce ECS Task Definition Least-Privilege IAM Role & Single-Purpose Auditor, and run `cleanup_resources()` for instant teardown.
* **`code_04_service_awsvpc_tagging_guard.py` (`Notes [1, 2, 3]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce ECS Service awsvpc Network Mode & Managed Tag Propagation Guard, and run `cleanup_resources()` for instant teardown.
* **`code_05_vpc_privatelink_isolator.py` (`Notes [2, 3, 9]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Private Subnet & AWS PrivateLink VPC Endpoint Isolator for ECR and Logs, and run `cleanup_resources()` for instant teardown.
* **`code_06_alb_tls_waf_guard.py` (`Notes [2, 8]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Application Load Balancer HTTPS/TLS Listener & AWS WAF Association Enforcer, and run `cleanup_resources()` for instant teardown.
* **`code_07_service_connect_mtls_guard.py` (`Notes [3, 8, 9]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Native ECS Service Connect mTLS Enforcer & Retired App Mesh Blocker, and run `cleanup_resources()` for instant teardown.
* **`code_08_imds_blocker_flowlogs_guard.py` (`Notes [3, 8, 9]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce EC2 Container Metadata (IMDS) Blocker & VPC Flow Logs Enforcer, and run `cleanup_resources()` for instant teardown.
* **`code_09_task_limits_sigterm_guard.py` (`Notes [1, 4, 6, 10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce ECS Task CPU/Memory Hard Limits & SIGTERM StopTimeout Enforcer, and run `cleanup_resources()` for instant teardown.
* **`code_10_autoscaling_headroom_guard.py` (`Notes [4, 7]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce ECS Service Application Auto Scaling Target Tracking & Headroom Guard, and run `cleanup_resources()` for instant teardown.
* **`code_11_multi_az_spot_capacity_guard.py` (`Notes [4, 5]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Multi-AZ High Availability & Fargate/EC2 Spot Capacity Provider Strategy Guard, and run `cleanup_resources()` for instant teardown.
* **`code_12_rolling_deployment_draining_tuner.py` (`Notes [6, 7]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Zero-Downtime ECS Rolling Deployment & ALB Connection Draining Tuner, and run `cleanup_resources()` for instant teardown.
* **`code_13_efs_tls_access_point_guard.py` (`Notes [5]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Amazon EFS Encryption-in-Transit (TLS) & POSIX Access Point Enforcer, and run `cleanup_resources()` for instant teardown.
* **`code_14_ebs_az_pinning_backup_guard.py` (`Notes [5, 6]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Amazon EBS Volume Single-AZ Placement Pinning & Snapshot Backup Guard, and run `cleanup_resources()` for instant teardown.
* **`code_15_fsx_windows_smb_guard.py` (`Notes [6]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce FSx for Windows File Server SMB Encryption & Secrets Manager Credential Binder, and run `cleanup_resources()` for instant teardown.
* **`code_16_api_throttling_quota_guard.py` (`Notes [7]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce ECS API Throttling EventBridge Monitor & CloudWatch Quota Alarm, and run `cleanup_resources()` for instant teardown.
* **`code_17_dynamic_secrets_zero_plaintext_guard.py` (`Notes [8, 9]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Dynamic Secrets Manager Injection & Zero Plaintext Env Vars Guard, and run `cleanup_resources()` for instant teardown.
* **`code_18_nonroot_readonly_fs_guard.py` (`Notes [10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Container Non-Root User & Read-Only Root Filesystem Hardening Guard, and run `cleanup_resources()` for instant teardown.
* **`code_19_privileged_capabilities_guard.py` (`Notes [9, 10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Privileged Container Blocker & Linux Kernel Capabilities Dropper, and run `cleanup_resources()` for instant teardown.
* **`code_20_fargate_kms_firelens_guard.py` (`Notes [1, 9, 10]`):** Set `EXPECTED_ACCOUNT_ID`, execute the guard function to enforce Fargate Ephemeral Storage KMS CMK Encryption & FireLens Log Router Guard, and run `cleanup_resources()` for instant teardown.
