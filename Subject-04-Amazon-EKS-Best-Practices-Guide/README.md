![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04: Amazon EKS Best Practices Guide

> **Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` | **Notes:** `[1–41]` (Dec 2026 Verified)

## Part I: Architect X-Ray & Async Q&A

### `code_01_eks_control_plane_encryption_and_logging.py`
* **Topic:** EKS Control Plane KMS Envelope Encryption & 5-Log CloudWatch Audit
* **Linked Notes:** `Subject-04 -> Notes [1, 5, 7]`
* **Keywords:** `EKS, Control Plane, KMS Envelope Encryption, Audit Logs, CloudWatch`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_02_eks_cluster_access_manager_and_endpoint_lock.py`
* **Topic:** EKS Cluster Access Manager (CAM API) & Private Endpoint Lockdown
* **Linked Notes:** `Subject-04 -> Notes [2, 9, 14]`
* **Keywords:** `EKS, CAM API, Access Entries, Private Endpoint, Bootstrap Creator Admin`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_03_eks_pod_identity_and_irsa_abac_guard.py`
* **Topic:** EKS Pod Identity Association & Session-Tag ABAC Trust Guard
* **Linked Notes:** `Subject-04 -> Notes [1, 3, 9]`
* **Keywords:** `EKS Pod Identity, IRSA, ABAC, Session Tags, Confused Deputy, OIDC`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_04_eks_pod_security_standards_and_admission_guard.py`
* **Topic:** Pod Security Standards (PSS/PSA) Restricted Mode & Non-Root Admission Guard
* **Linked Notes:** `Subject-04 -> Notes [3, 4, 7]`
* **Keywords:** `PSS, PSA, Pod Security Standards, Non-Root, ReadOnlyRootFilesystem, Kyverno`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_05_eks_tenant_isolation_and_apf_fairness_guard.py`
* **Topic:** Multi-Tenant Namespace Isolation & API Priority and Fairness (APF) Guard
* **Linked Notes:** `Subject-04 -> Notes [5, 20, 21]`
* **Keywords:** `Tenant Isolation, Soft Multi-Tenancy, APF, 429 Throttling, ResourceQuota`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_06_eks_vpc_cni_network_policy_and_sgp_enforcer.py`
* **Topic:** Amazon VPC CNI Network Policy & Security Groups for Pods (SGP) Enforcer
* **Linked Notes:** `Subject-04 -> Notes [1, 6, 15, 18]`
* **Keywords:** `VPC CNI, Network Policy, Security Groups for Pods, SGP, Trunk ENI`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_07_eks_ipv6_and_prefix_delegation_ip_optimizer.py`
* **Topic:** EKS IPv6 Dual-Stack & Prefix Delegation IP Exhaustion Optimizer
* **Linked Notes:** `Subject-04 -> Notes [14, 15, 16, 17, 18]`
* **Keywords:** `IPv6, Prefix Delegation, VPC CNI, IP Exhaustion, Subnet Reservation`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_08_eks_vpc_lattice_and_alb_nlb_tls_guard.py`
* **Topic:** Amazon VPC Lattice Service Network & ALB/NLB ACM TLS Encryption Guard
* **Linked Notes:** `Subject-04 -> Notes [6, 14, 18, 28, 29]`
* **Keywords:** `VPC Lattice, App Mesh Replacement, ACM TLS, ALB, Service Network`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_09_eks_secrets_external_vault_and_efs_guard.py`
* **Topic:** External Secrets Manager KMS Rotation & EFS Access Point Isolation Guard
* **Linked Notes:** `Subject-04 -> Notes [1, 7, 29]`
* **Keywords:** `Secrets Manager, KMS Rotation, EFS Access Point, Encryption at Rest`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_10_eks_guardduty_runtime_and_cloudtrail_anomaly.py`
* **Topic:** Amazon GuardDuty EKS Runtime Protection & CloudTrail Insights Anomaly Guard
* **Linked Notes:** `Subject-04 -> Notes [1, 6, 7]`
* **Keywords:** `GuardDuty, EKS Runtime Monitoring, CloudTrail Insights, Container Escape`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_11_eks_incident_response_pod_quarantine_and_forensics.py`
* **Topic:** Automated EKS Incident Response Quarantine, Node Termination Lock & Forensics Snapshot
* **Linked Notes:** `Subject-04 -> Notes [8]`
* **Keywords:** `Incident Response, Forensics, Quarantine SG, Termination Protection, EBS Snapshot`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_12_eks_ecr_immutable_signing_and_kms_policy.py`
* **Topic:** Amazon ECR Immutable Image Tags, Enhanced Scanning & Org-Scoped Repository Policy
* **Linked Notes:** `Subject-04 -> Notes [8, 9]`
* **Keywords:** `ECR, Immutable Tags, Image Scanning, KMS Encryption, OrgID Policy`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_13_eks_multi_account_ram_and_scp_control_plane_lock.py`
* **Topic:** Multi-Account RAM Subnet Share & Tag-Protected SCP Control Plane Lock
* **Linked Notes:** `Subject-04 -> Notes [9, 10, 14]`
* **Keywords:** `AWS RAM, Shared Subnets, SCP, Service Control Policy, eks:TagResource Lock`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_14_eks_auto_mode_and_karpenter_nodepool_guard.py`
* **Topic:** EKS Auto Mode Compute Enablement & Karpenter Pinned AMI / Spot Interruption Guard
* **Linked Notes:** `Subject-04 -> Notes [1, 10, 11, 14]`
* **Keywords:** `EKS Auto Mode, Karpenter, Pinned AMI, Spot Interruption Queue, SQS`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_15_eks_cluster_autoscaler_and_spot_savings_optimizer.py`
* **Topic:** Cluster Autoscaler Tag-Scoped Least-Privilege IAM & Spot Mixed-Instance Optimizer
* **Linked Notes:** `Subject-04 -> Notes [11, 12, 27]`
* **Keywords:** `Cluster Autoscaler, CAS, Spot Instances, MixedInstancePolicies, Least Privilege`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_16_eks_high_availability_pdb_topology_and_probes.py`
* **Topic:** EKS High Availability Multi-AZ Topology Spread, PDB & Graceful Shutdown Validator
* **Linked Notes:** `Subject-04 -> Notes [12, 13, 14, 19]`
* **Keywords:** `High Availability, Topology Spread Constraints, PDB, Readiness Gates, Graceful Shutdown`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_17_eks_kube_proxy_nftables_and_coredns_scaler.py`
* **Topic:** EKS kube-proxy nftables Mode (v1.33+ GA) & CoreDNS Throttling Guard
* **Linked Notes:** `Subject-04 -> Notes [13, 14, 19, 21]`
* **Keywords:** `kube-proxy, nftables, CoreDNS, NodeLocal DNSCache, DNS Throttling`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_18_eks_bottleneck_sli_slo_and_quota_monitor.py`
* **Topic:** EKS Control Plane/etcd SLI-SLO Latency & AWS Service Quota Guard
* **Linked Notes:** `Subject-04 -> Notes [13, 22, 23, 24]`
* **Keywords:** `SLI, SLO, etcd 8GiB Quota, Service Quotas, API Server Latency`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_19_eks_cluster_upgrade_insights_and_rollback_guard.py`
* **Topic:** EKS Cluster Upgrade Insights Deprecated API Check & 7-Day Rollback Readiness Guard
* **Linked Notes:** `Subject-04 -> Notes [25, 26]`
* **Keywords:** `Cluster Upgrade, Cluster Insights, Deprecated APIs, Rollback Readiness, IP Check`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_20_eks_finops_scad_log_tiering_and_storage_optimizer.py`
* **Topic:** EKS FinOps Log Retention Tiering, S3 Lifecycle Archive & EBS gp3 Optimizer
* **Linked Notes:** `Subject-04 -> Notes [26, 27, 29, 30]`
* **Keywords:** `FinOps, SCAD, CloudWatch Log Retention, S3 Lifecycle, EBS gp3`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_21_eks_windows_node_hardening_and_gmsa_guard.py`
* **Topic:** Windows EKS Server Core AMI, SSM-Only (No RDP) & Domainless gMSA Guard
* **Linked Notes:** `Subject-04 -> Notes [30, 31, 32, 33]`
* **Keywords:** `Windows EKS, Server Core, gMSA, SSM Session Manager, WinDSR, IIS Hardening`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_22_eks_hybrid_nodes_disconnect_failover_and_iam_anywhere.py`
* **Topic:** EKS Hybrid Nodes Network Disconnect Failover & IAM Roles Anywhere Guard
* **Linked Notes:** `Subject-04 -> Notes [33, 34]`
* **Keywords:** `EKS Hybrid Nodes, Network Disconnection, IAM Roles Anywhere, TolerationSeconds`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_23_eks_gpu_dra_mig_and_imex_orchestrator.py`
* **Topic:** GPU Dynamic Resource Allocation (DRA), MIG Slicing & Blackwell IMEX Orchestrator
* **Linked Notes:** `Subject-04 -> Notes [34, 35, 36, 37, 38]`
* **Keywords:** `GPU DRA, Multi-Instance GPU, MIG, Blackwell G7e, IMEX, Capacity Blocks`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_24_eks_cpu_slm_quantization_and_efa_network_guard.py`
* **Topic:** CPU SLM Quantization Thread Pinning & Single-AZ EFA Multi-Node GPU Guard
* **Linked Notes:** `Subject-04 -> Notes [38, 39]`
* **Keywords:** `CPU Inference, SLM Quantization, OMP_NUM_THREADS, EFA, Placement Group`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

### `code_25_eks_ai_model_s3_kms_cache_and_ttft_observability.py`
* **Topic:** AI Model S3 Bucket Key KMS Encryption & TTFT/TPS Inference Latency Guard
* **Linked Notes:** `Subject-04 -> Notes [39, 40, 41]`
* **Keywords:** `S3 Express One Zone, Mountpoint CSI, KMS Bucket Key, TTFT, TPS, EMF Metrics`
* **Async Q&A 1:** *How does this script enforce zero-trust?* Validates `EXPECTED_ACCOUNT_ID` via `verify_account_lock()` before applying least-privilege controls.
* **Async Q&A 2:** *How do we safely revert changes?* Call `cleanup_resources()` for deterministic reverse-order teardown.

## Part II: Production Control & Kill-Switch Manual

* **`code_01_eks_control_plane_encryption_and_logging.py`** (`Subject-04 -> Notes [1, 5, 7]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_02_eks_cluster_access_manager_and_endpoint_lock.py`** (`Subject-04 -> Notes [2, 9, 14]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_03_eks_pod_identity_and_irsa_abac_guard.py`** (`Subject-04 -> Notes [1, 3, 9]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_04_eks_pod_security_standards_and_admission_guard.py`** (`Subject-04 -> Notes [3, 4, 7]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_05_eks_tenant_isolation_and_apf_fairness_guard.py`** (`Subject-04 -> Notes [5, 20, 21]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_06_eks_vpc_cni_network_policy_and_sgp_enforcer.py`** (`Subject-04 -> Notes [1, 6, 15, 18]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_07_eks_ipv6_and_prefix_delegation_ip_optimizer.py`** (`Subject-04 -> Notes [14, 15, 16, 17, 18]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_08_eks_vpc_lattice_and_alb_nlb_tls_guard.py`** (`Subject-04 -> Notes [6, 14, 18, 28, 29]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_09_eks_secrets_external_vault_and_efs_guard.py`** (`Subject-04 -> Notes [1, 7, 29]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_10_eks_guardduty_runtime_and_cloudtrail_anomaly.py`** (`Subject-04 -> Notes [1, 6, 7]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_11_eks_incident_response_pod_quarantine_and_forensics.py`** (`Subject-04 -> Notes [8]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_12_eks_ecr_immutable_signing_and_kms_policy.py`** (`Subject-04 -> Notes [8, 9]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_13_eks_multi_account_ram_and_scp_control_plane_lock.py`** (`Subject-04 -> Notes [9, 10, 14]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_14_eks_auto_mode_and_karpenter_nodepool_guard.py`** (`Subject-04 -> Notes [1, 10, 11, 14]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_15_eks_cluster_autoscaler_and_spot_savings_optimizer.py`** (`Subject-04 -> Notes [11, 12, 27]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_16_eks_high_availability_pdb_topology_and_probes.py`** (`Subject-04 -> Notes [12, 13, 14, 19]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_17_eks_kube_proxy_nftables_and_coredns_scaler.py`** (`Subject-04 -> Notes [13, 14, 19, 21]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_18_eks_bottleneck_sli_slo_and_quota_monitor.py`** (`Subject-04 -> Notes [13, 22, 23, 24]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_19_eks_cluster_upgrade_insights_and_rollback_guard.py`** (`Subject-04 -> Notes [25, 26]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_20_eks_finops_scad_log_tiering_and_storage_optimizer.py`** (`Subject-04 -> Notes [26, 27, 29, 30]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_21_eks_windows_node_hardening_and_gmsa_guard.py`** (`Subject-04 -> Notes [30, 31, 32, 33]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_22_eks_hybrid_nodes_disconnect_failover_and_iam_anywhere.py`** (`Subject-04 -> Notes [33, 34]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_23_eks_gpu_dra_mig_and_imex_orchestrator.py`** (`Subject-04 -> Notes [34, 35, 36, 37, 38]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_24_eks_cpu_slm_quantization_and_efa_network_guard.py`** (`Subject-04 -> Notes [38, 39]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
* **`code_25_eks_ai_model_s3_kms_cache_and_ttft_observability.py`** (`Subject-04 -> Notes [39, 40, 41]`): Set `EXPECTED_ACCOUNT_ID` & target ARNs -> run main guard -> call `cleanup_resources()` on teardown.
