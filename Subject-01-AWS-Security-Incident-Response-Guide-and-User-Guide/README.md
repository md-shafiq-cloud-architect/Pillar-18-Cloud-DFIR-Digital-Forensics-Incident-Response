![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: AWS Security Incident Response Guide & User Guide

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-18-Cloud-DFIR-Digital-Forensics-Incident-Response`  
**Verified Source Notes:** `Subject-01 -> Notes [1..17]`

---

## [`code_01_security_and_forensics_ou_isolation_guard.py`](./code_01_security_and_forensics_ou_isolation_guard.py) — Security OU & Forensics OU Isolation Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2]`

### Architect X-Ray
Enforces AWS Organizations All Features with a dedicated Security OU (Log Archival + Tooling) and isolated Forensics OU.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass all_feat=True, sec_ou=True, for_ou=True.
* **2. Tightening vs. Relaxation:** Tighten with SCPs blocking log deletion in Log Archival and denying outbound internet in Forensics OU.
* **3. Live Execution & Verification:** `python3 code_01_security_and_forensics_ou_isolation_guard.py | aws organizations list-organizational-units-for-parent --parent-id <root-id>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and lock Forensics OU accounts during active investigations.

---

## [`code_02_ir_tagging_and_distribution_contact_guard.py`](./code_02_ir_tagging_and_distribution_contact_guard.py) — Alternate Distribution Contacts & No-PII Tagging Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 10, 14]`

### Architect X-Ray
Requires MFA-protected corporate email distribution lists for Security alternate contacts and blocks PII/secrets in AWS tags.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass email='soc-ir-alerts@corp.internal', mfa_ok=True, tags={'Env': 'Prod', 'IRState': 'Clean'}.
* **2. Tightening vs. Relaxation:** Tighten with SCP tag policies enforcing Owner and DataClassification tags on all resources.
* **3. Live Execution & Verification:** `python3 code_02_ir_tagging_and_distribution_contact_guard.py | aws account get-alternate-contact --alternate-contact-type SECURITY`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and scrub any tag values containing sensitive identifiers.

---

## [`code_03_basic_logging_trifecta_and_retention_guard.py`](./code_03_basic_logging_trifecta_and_retention_guard.py) — Basic Logging Trifecta & Retention Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 4, 8]`

### Architect X-Ray
Enforces the AWS basic logging trifecta (CloudTrail, VPC Flow Logs, Route 53 resolver query logs) with >= 90-day retention.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ct_on=True, vpc_on=True, r53_on=True, and ret_days=365 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten retention to 365 days in S3 Object Lock and 7 years in Glacier for regulated workloads.
* **3. Live Execution & Verification:** `python3 code_03_basic_logging_trifecta_and_retention_guard.py | aws cloudtrail describe-trails`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and verify S3 log bucket Object Lock immutability.

---

## [`code_04_inactive_region_guardduty_and_sh_guard.py`](./code_04_inactive_region_guardduty_and_sh_guard.py) — All-Region (Including Inactive) GuardDuty & Security Hub Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 6, 9]`

### Architect X-Ray
Enforces Amazon GuardDuty across all regions (including inactive regions where attackers hide) and Security Hub CSPM.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass regions_ok=True, sh_ok=True, and pre_checked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with GuardDuty S3, EKS, Malware, and Runtime Protection enabled organization-wide.
* **3. Live Execution & Verification:** `python3 code_04_inactive_region_guardduty_and_sh_guard.py | aws guardduty list-detectors`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and manually triage pre-existing findings created before onboarding.

---

## [`code_05_delegated_admin_and_slr_onboarding_guard.py`](./code_05_delegated_admin_and_slr_onboarding_guard.py) — Delegated Admin & Security-IR Service-Linked Roles Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 7, 10, 13]`

### Architect X-Ray
Delegates AWS Security Incident Response to a dedicated Security Tooling member account and verifies both required SLRs exist.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass is_mgmt=False, core_slr=True, and triage_slr=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with SCPs preventing removal of delegated administrator during active subscriptions.
* **3. Live Execution & Verification:** `python3 code_05_delegated_admin_and_slr_onboarding_guard.py | aws organizations list-delegated-administrators --service-principal https://amazonaws.com`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete SLRs manually only if intentionally cancelling membership.

---

## [`code_06_ir_team_and_case_watcher_limit_guard.py`](./code_06_ir_team_and_case_watcher_limit_guard.py) — IR Team (2–10 Members) & Case Watcher Quota Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 8, 10]`

### Architect X-Ray
Enforces 2–10 emergency team contacts, caps per-case read-only watchers at <= 30, and ensures root-level accounts move into OUs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass team_cnt=5, watcher_cnt=12, and moved_to_ou=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten watcher IAM permissions using AWS-provided least-privilege watcher policy templates.
* **3. Live Execution & Verification:** `python3 code_06_ir_team_and_case_watcher_limit_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke external watcher access immediately after case closure.

---

## [`code_07_known_good_suppression_and_archive_guard.py`](./code_07_known_good_suppression_and_archive_guard.py) — Known-Good Scanner & SIRTriage Auto-Archiving Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 7, 9]`

### Architect X-Ray
Registers authorized scanner CIDRs/pen-tests, enforces 'SIRTriage-' suppression prefixes, and blocks auto-archiving posture findings.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cidrs_ok=True, prefix='SIRTriage-QualysScanner', and posture_arch=False.
* **2. Tightening vs. Relaxation:** Tighten suppression rules with narrow IP CIDRs and time-bounded pen-test windows.
* **3. Live Execution & Verification:** `python3 code_07_known_good_suppression_and_archive_guard.py | aws guardduty list-filters --detector-id <id>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete expired SIRTriage- suppression filters.

---

## [`code_08_ec2_triage_ssm_and_supported_os_guard.py`](./code_08_ec2_triage_ssm_and_supported_os_guard.py) — EC2 Triage SSM Agent & Supported OS Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 7, 16]`

### Architect X-Ray
Validates online SSM Agent, supported Linux/Windows OS, and AWSSecurityIncidentResponseInvestigationPolicy for volatile EC2 Triage.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ssm_ok=True, os_name='amazon-linux-2023', and pol_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with SSM VPC endpoints so isolated instances can still respond to EC2 Triage commands.
* **3. Live Execution & Verification:** `python3 code_08_ec2_triage_ssm_and_supported_os_guard.py | aws ssm describe-instance-information`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and restrict ssm:SendCommand access after forensic capture.

---

## [`code_09_ec2_memory_before_stop_forensic_guard.py`](./code_09_ec2_memory_before_stop_forensic_guard.py) — 8-Step EC2 Forensic Capture (Memory Before Stop) Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Enforces capturing volatile EC2 memory dumps BEFORE stopping/isolating instances, taking EBS snapshots, and analyzing only cloned copies.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ebs_ok=True, mem_ok=True, stopped_early=False, and copy_only=True.
* **2. Tightening vs. Relaxation:** Tighten with Automated Forensics Orchestrator for Amazon EC2 and SHA-256 chain-of-custody logs.
* **3. Live Execution & Verification:** `python3 code_09_ec2_memory_before_stop_forensic_guard.py | aws ec2 describe-snapshots --owner-ids self`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and copy forensic EBS snapshots to the isolated Forensics OU.

---

## [`code_10_source_containment_sg_waf_s3_guard.py`](./code_10_source_containment_sg_waf_s3_guard.py) — Source Containment (Isolation SG, WAF IPSet, S3 Policy) Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 9]`

### Architect X-Ray
Executes source containment using restrictive isolation Security Groups, AWS WAF malicious IP blocklists, and S3 bucket quarantine policies.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sg_ok=True, waf_ok=True, and s3_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated AWSSupport-ContainEC2Instance and ContainS3Resource runbooks.
* **3. Live Execution & Verification:** `python3 code_10_source_containment_sg_waf_s3_guard.py | aws ec2 describe-security-groups`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and verify zero new ingress/egress flows on quarantined hosts.

---
## [`code_11_iam_access_key_containment_guard.py`](./code_11_iam_access_key_containment_guard.py) — IAM AKIA Key Disable & ASIA Session Revocation Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 9]`

### Architect X-Ray
Deactivates compromised permanent AKIA access keys, revokes active ASIA temporary sessions, and attaches ContainIAMPrincipal deny-all policies.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass akia_off=True, asia_rev=True, and deny_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with AWSSupport-ContainIAMPrincipal automation and SCP emergency credential lockdowns.
* **3. Live Execution & Verification:** `python3 code_11_iam_access_key_containment_guard.py | aws iam list-access-keys`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate all remaining IAM/SSO credentials.

---

## [`code_12_destination_nacl_and_isolation_vpc_guard.py`](./code_12_destination_nacl_and_isolation_vpc_guard.py) — Destination Containment (NACL, Isolation VPC, ALB Detach) Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Applies stateless subnet NACLs, detaches compromised instances from ELB/AutoScaling, and moves workloads into an Isolation VPC.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass nacl_ok=True, detached_ok=True, and iso_vpc=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with dedicated forensic subnets having zero NAT/IGW routes.
* **3. Live Execution & Verification:** `python3 code_12_destination_nacl_and_isolation_vpc_guard.py | aws ec2 describe-network-acls`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and suspend AutoScaling processes before instance isolation.

---

## [`code_13_containment_preference_policy_guard.py`](./code_13_containment_preference_policy_guard.py) — Containment Preferences & StackSet Readiness Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 8, 9]`

### Architect X-Ray
Validates Security-IR containment preferences ('Approval required', 'Contain confirmed', 'Contain suspected') and SUCCEEDED StackSet roles.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass pref_mode='Contain confirmed', stack_ok=True, and rev_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten production critical accounts with 'Approval required' while automating 'Contain confirmed' in dev/staging.
* **3. Live Execution & Verification:** `python3 code_13_containment_preference_policy_guard.py | aws cloudformation list-stack-instances --stack-set-name AWSSecurityIncidentResponseContainment`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revert reversible containment policies once verified clean.

---

## [`code_14_ai_investigative_agent_governance_guard.py`](./code_14_ai_investigative_agent_governance_guard.py) — AI Investigative Agent (Bedrock) Governance Guard
**Linked Source Notes:** `Subject-01 -> Notes [9, 12, 17]`

### Architect X-Ray
Enforces human engineer oversight on AI Investigative Agent summaries in AWS-supported cases and verifies zero customer data model training.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass case_type='AWS-supported', human_ok=True, and privacy_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with dual human sign-off before executing containment actions suggested by AI findings.
* **3. Live Execution & Verification:** `python3 code_14_ai_investigative_agent_governance_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and review AWSServiceRoleForSupport CloudTrail audit logs.

---

## [`code_15_case_lifecycle_and_5day_sla_guard.py`](./code_15_case_lifecycle_and_5day_sla_guard.py) — Case Lifecycle, 5-Day Activity & Secret Redaction Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 8, 10, 12]`

### Architect X-Ray
Prevents 5-business-day auto-closure on proactive cases, blocks pasting secrets in free-form fields, and requires AV-scanned attachments.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass idle_days=1, desc_text='Investigating anomalous S3 ListBuckets call', and av_ok=True.
* **2. Tightening vs. Relaxation:** Tighten SOC response SLAs to < 24 hours on AWS Responder inquiries.
* **3. Live Execution & Verification:** `python3 code_15_case_lifecycle_and_5day_sla_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and purge any sensitive attachments before the 7-day post-close window.

---

## [`code_16_eventbridge_security_ir_pattern_guard.py`](./code_16_eventbridge_security_ir_pattern_guard.py) — EventBridge 'aws.security-ir' & Ticketing Sync Guard
**Linked Source Notes:** `Subject-01 -> Notes [6, 11, 12]`

### Architect X-Ray
Routes 'aws.security-ir' Case, Comment, and Membership events to SNS, Lambda, Jira, Slack, or ServiceNow automation targets.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass src='aws.security-ir', d_types=['Case Created', 'Case Comment Added'], and target_ok=True.
* **2. Tightening vs. Relaxation:** Tighten with KMS-encrypted SNS topics and bi-directional Jira/ServiceNow ticket sync.
* **3. Live Execution & Verification:** `python3 code_16_eventbridge_security_ir_pattern_guard.py | aws events list-rules`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and disable noisy EventBridge targets during rule maintenance.

---

## [`code_17_confused_deputy_source_arn_guard.py`](./code_17_confused_deputy_source_arn_guard.py) — Cross-Service Confused Deputy (aws:SourceArn) Guard
**Linked Source Notes:** `Subject-01 -> Notes [12, 15]`

### Architect X-Ray
Prevents cross-service confused deputy attacks using aws:SourceArn and aws:SourceAccount condition keys alongside TLS 1.2/1.3 PFS.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass arn_ok=True, acct_ok=True, and tls_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten all service resource policies with exact organization and delegated-admin ARN conditions.
* **3. Live Execution & Verification:** `python3 code_17_confused_deputy_source_arn_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and audit IAM trust policies with IAM Access Analyzer.

---

## [`code_18_eradication_and_close_account_guard.py`](./code_18_eradication_and_close_account_guard.py) — Eradication, Golden AMI Rebuild & CloseAccount Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 9]`

### Architect X-Ray
Purges unauthorized resources, rebuilds compromised hosts from clean patched AMIs, and closes tainted accounts via Organizations CloseAccount.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass purged_ok=True, rebuilt_ok=True, and closed_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with GuardDuty Malware scans and ScoutSuite/Prowler post-eradication posture audits.
* **3. Live Execution & Verification:** `python3 code_18_eradication_and_close_account_guard.py | aws configservice get-compliance-summary-by-config-rule`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and verify legacy account closure in AWS Organizations.

---

## [`code_19_ir_six_latency_metrics_guard.py`](./code_19_ir_six_latency_metrics_guard.py) — AWS 6 IR Latency Metrics (MTTA, MTTC, Dwell Time) Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 7]`

### Architect X-Ray
Tracks MTTD, MTTA (<= 15m), MTTR, MTTC (<= 240m), Recovery Time, and Attacker Dwell Time (<= 24h) alongside GetFindingMetrics.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mtta=8, mttc=45, and dwell_hr=2 into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten MTTC targets to <= 15 minutes via automated SOAR containment playbooks.
* **3. Live Execution & Verification:** `python3 code_19_ir_six_latency_metrics_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and export monthly Security-IR metrics for executive review.

---

## [`code_20_simulation_tier_and_aar_guard.py`](./code_20_simulation_tier_and_aar_guard.py) — Tabletop/Purple/Red Team Simulation & AAR Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 4]`

### Architect X-Ray
Enforces quarterly Tabletop, Purple Team, or Pen-Test-compliant Red Team exercises and stores After Action Reports (AAR) with IOCs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tier='purple-team', policy_ok=True, and aar_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with mandatory AWS Penetration Testing policy checks prior to any Red Team simulation.
* **3. Live Execution & Verification:** `python3 code_20_simulation_tier_and_aar_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and feed extracted IOCs into GuardDuty threat lists.

---
