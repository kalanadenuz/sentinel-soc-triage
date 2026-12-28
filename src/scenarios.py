"""Realistic synthetic SOC incident scenarios and cached demo outputs."""

from __future__ import annotations

SCENARIOS: dict[str, dict] = {
    "lateral_movement": {
        "title": "Suspected Ransomware Lateral Movement",
        "tag": "INC-2026-0412",
        "report": """Timestamp: 2026-10-14 02:18 UTC
Environment: Production Corporate + Finance VLAN

EDR & SIEM Telemetry:
- Host FIN-WKSTN-042 executed encoded PowerShell spawning rundll32.exe at 02:04 UTC.
- 14 failed Kerberos TGS requests followed by 3 successful service-account logons across SRV-FILE-02 and SRV-BACKUP-01.
- Outbound encrypted beacon traffic increased by 310% to 185.220.101.47 on port 443.
- Volume Shadow Copy deletion attempt blocked on SRV-FILE-02 by policy.

Service Impact:
- SRV-FILE-02 hosts payroll and invoicing exports for 480 employees.
- SRV-BACKUP-01 holds nightly immutable snapshots (last clean snapshot: 00:00 UTC).
- On-call team: 1 SOC Tier-2 analyst and 1 infrastructure engineer available.

Data Sensitivity:
- Finance VLAN contains regulated employee PII and payment batch records.""",
    },
    "credential_stuffing": {
        "title": "API Credential Stuffing & Token Abuse",
        "tag": "INC-2026-0419",
        "report": """Timestamp: 2026-10-18 19:42 UTC
Environment: Customer Portal & Public Auth API

Gateway & Auth Logs:
- 48,200 POST /v2/auth/login attempts over 14 minutes from 92 distributed residential IPs.
- 19 accounts logged in successfully with impossible-travel deltas (>2,400 km in 10 minutes).
- Refresh token rotation spiked 180% on mobile API client v3.2.
- MFA is optional for legacy enterprise accounts (6 of the 19 affected accounts have MFA disabled).

Service Impact:
- Auth API p95 latency rose from 140 ms to 980 ms; 2.1% of legitimate logins timed out.
- Customer support queue grew from 12 to 67 open tickets in 20 minutes.
- Checkout and billing services remain healthy.

Data Sensitivity:
- Affected accounts can view order history and masked billing addresses.""",
    },
    "cloud_exposure": {
        "title": "Misconfigured Object Storage & Key Leak",
        "tag": "INC-2026-0427",
        "report": """Timestamp: 2026-10-21 11:05 UTC
Environment: Cloud Analytics Workspace (AWS us-east-1)

CloudTrail & Secret Scanner Findings:
- Bucket analytics-exports-prod had public read ACL enabled during a Terraform hotfix at 10:12 UTC.
- 3 external GET requests downloaded archive customer-cohort-2026q3.parquet (42 MB) before alert fired.
- Static CI access key AKIA...9F2Q appeared in a public GitHub commit 38 minutes ago.
- Automated scanner revoked zero keys yet because production ETL depends on that IAM user.

Service Impact:
- Analytics dashboard refreshes every hour using the flagged ETL key.
- Customer-facing production app is unaffected.
- Legal and DPO teams require notification assessment within 72 hours if PII is exposed.

Data Sensitivity:
- Export archive may contain hashed email IDs and regional usage aggregates.""",
    },
}


# Pre-computed deterministic demo outputs so hosted portfolio demos work even with no API keys.
DEMO_RESULTS: dict[str, dict] = {
    "lateral_movement": {
        "telemetry_output": {
            "agent_name": "Log & Telemetry Analyst",
            "findings": [
                "Encoded PowerShell spawned rundll32.exe on FIN-WKSTN-042, indicating initial execution or loader activity.",
                "Lateral pivot sequence detected from workstation to SRV-FILE-02 and SRV-BACKUP-01 via service account.",
                "Outbound encrypted beacon volume rose 310% to a single external IP on port 443.",
            ],
            "evidence": [
                "FIN-WKSTN-042 executed encoded PowerShell spawning rundll32.exe at 02:04 UTC",
                "14 failed Kerberos TGS requests followed by 3 successful service-account logons",
                "Volume Shadow Copy deletion attempt blocked on SRV-FILE-02",
            ],
            "confidence": 88,
            "concerns": [
                "Command-line arguments for the PowerShell payload are not yet captured in the alert summary.",
                "No process tree data from SRV-BACKUP-01 confirming whether backup binaries were touched.",
            ],
            "recommendation": "Preserve volatile memory and EDR timelines for FIN-WKSTN-042, SRV-FILE-02, and SRV-BACKUP-01.",
        },
        "threat_intel_output": {
            "agent_name": "Threat Intelligence Analyst",
            "findings": [
                "Activity matches classic pre-ransomware staging: discovery, credential abuse, C2 beaconing, and shadow-copy tampering.",
                "Maps to MITRE ATT&CK T1059.001 (PowerShell), T1078 (Valid Accounts), T1490 (Inhibit System Recovery).",
                "External destination 185.220.101.47 matches high-risk anonymization/relay infrastructure patterns.",
            ],
            "evidence": [
                "Outbound encrypted beacon traffic increased by 310% to 185.220.101.47:443",
                "Volume Shadow Copy deletion attempt blocked on SRV-FILE-02",
            ],
            "confidence": 82,
            "concerns": [
                "No IOC hash or malware family signature provided to attribute a specific ransomware group.",
                "IP reputation should be confirmed against live threat feeds before blocking globally.",
            ],
            "recommendation": "Block outbound traffic to 185.220.101.47 at the perimeter firewall and hunt for sibling beacons.",
        },
        "impact_output": {
            "agent_name": "Service Impact & Capacity Analyst",
            "findings": [
                "Payroll and invoicing exports for 480 employees depend on SRV-FILE-02.",
                "Clean immutable snapshot exists on SRV-BACKUP-01 as of 00:00 UTC (2h18m RPO).",
                "Only two on-call responders are currently online, creating a bandwidth bottleneck during containment.",
            ],
            "evidence": [
                "SRV-FILE-02 hosts payroll and invoicing exports for 480 employees",
                "Last clean snapshot: 00:00 UTC",
                "On-call team: 1 SOC Tier-2 analyst and 1 infrastructure engineer available",
            ],
            "confidence": 85,
            "concerns": [
                "Hard-isolating SRV-FILE-02 during business hours could delay payroll processing.",
                "Insufficient staffing to run full forensics, credential rotation, and stakeholder comms simultaneously.",
            ],
            "recommendation": "Isolate the workstation immediately, stage clean failover for SRV-FILE-02, and page the secondary on-call engineer.",
        },
        "severity_output": {
            "severity": "CRITICAL",
            "confidence": 87,
            "rationale": "Active lateral movement toward backup infrastructure combined with shadow-copy deletion attempts and regulated finance PII exposure meets CRITICAL incident criteria.",
            "key_risks": [
                "Potential encryption of payroll and invoicing file shares affecting 480 employees.",
                "Possible compromise of SRV-BACKUP-01 recovery path if service credentials remain active.",
                "Regulated PII exposure requiring legal notification review.",
            ],
        },
        "planner_output": {
            "preferred_coa_id": "COA-2",
            "courses_of_action": [
                {
                    "id": "COA-1",
                    "title": "Monitor and Collect Only",
                    "objective": "Keep hosts online to capture full C2 payload and lateral path telemetry.",
                    "benefits": ["Zero immediate disruption to payroll exports", "Preserves live attacker tradecraft"],
                    "risks": ["Unacceptable risk of active ransomware deployment", "Could expose immutable backups"],
                    "resources_needed": ["1 SOC Tier-2 analyst", "SIEM elevated logging"],
                    "estimated_disruption": "Low",
                },
                {
                    "id": "COA-2",
                    "title": "Targeted Isolation & Credential Rotation",
                    "objective": "Isolate FIN-WKSTN-042, block C2 IP, disable abused service account, and restrict SRV-BACKUP-01 access.",
                    "benefits": ["Stops active lateral movement immediately", "Protects 00:00 UTC clean backup", "Allows forensic capture"],
                    "risks": ["Temporary disruption to scheduled ETL/payroll jobs", "Service account rotation may break linked scripts"],
                    "resources_needed": ["SOC Tier-2 analyst", "Infrastructure engineer", "IAM admin access"],
                    "estimated_disruption": "Medium",
                },
                {
                    "id": "COA-3",
                    "title": "Full Finance VLAN Shutdown",
                    "objective": "Disconnect the entire Finance VLAN and rotate all domain credentials simultaneously.",
                    "benefits": ["Maximum immediate containment blast-radius reduction"],
                    "risks": ["Full payroll and finance outage", "High operational escalation without confirmed multi-host spread"],
                    "resources_needed": ["Full IR team", "Network ops", "Executive approval"],
                    "estimated_disruption": "High",
                },
            ],
        },
        "debate_output": {
            "agreements": [
                "All three analysts agree the workstation execution and C2 beacon require immediate containment.",
                "Shadow-copy tampering on SRV-FILE-02 rules out passive monitoring (COA-1).",
            ],
            "disagreements": [
                "Threat Intel favors aggressive perimeter blocking immediately, while Service Impact cautions against cutting SRV-FILE-02 off before verifying job dependencies.",
            ],
            "missing_evidence": [
                "Decoded PowerShell payload and parent process details on FIN-WKSTN-042.",
                "Confirmation of whether SRV-BACKUP-01 snapshots remain intact and immutable.",
            ],
            "revised_conclusion": "Proceed with COA-2 (targeted isolation plus C2 block and service-account rotation), while verifying immutable snapshot integrity before triggering broader VLAN containment.",
        },
        "governance_output": {
            "verdict": "REQUIRES_HUMAN_REVIEW",
            "policy_checks": [
                "Finance VLAN contains regulated employee PII — privacy team notification threshold triggered.",
                "Disabling a production service account requires Incident Commander authorization.",
                "Shadow-copy tampering mandates formal evidence preservation chain of custody.",
            ],
            "data_privacy_risk": "High",
            "escalation_risk": "High",
            "reasoning": "Targeted containment affects payroll infrastructure and regulated PII systems; policy prohibits automated rotation of production service accounts without explicit human sign-off.",
        },
        "commander_brief": {
            "situation_summary": "A workstation on the Finance VLAN executed obfuscated PowerShell, beaconed to an external relay IP (+310% traffic), and pivoted to SRV-FILE-02 and SRV-BACKUP-01 before attempting shadow-copy deletion.",
            "severity": "CRITICAL",
            "recommended_action": "Execute COA-2: isolate FIN-WKSTN-042, block 185.220.101.47:443, verify the 00:00 UTC immutable backup, and rotate the compromised service account under Incident Commander sign-off.",
            "residual_risks": [
                "Undetected persistence on SRV-FILE-02 or SRV-BACKUP-01 until full forensic triage completes.",
                "Short-term delay to scheduled payroll batch exports.",
            ],
            "confidence": 86,
            "required_human_decisions": [
                "Approve targeted isolation of FIN-WKSTN-042 and rotation of the affected service account.",
                "Authorize legal and privacy liaison notification for potential Finance VLAN PII impact.",
                "Approve paging the secondary infrastructure engineer for backup verification.",
            ],
        },
    },
    "credential_stuffing": {
        "telemetry_output": {
            "agent_name": "Log & Telemetry Analyst",
            "findings": [
                "High-velocity login spray (48,200 attempts in 14 min) originated across 92 distributed residential IPs.",
                "19 successful logins exhibited impossible-travel anomalies (>2,400 km in 10 min).",
                "Auth API p95 latency spiked 7x from 140 ms to 980 ms.",
            ],
            "evidence": [
                "48,200 POST /v2/auth/login attempts over 14 minutes",
                "19 accounts logged in successfully with impossible-travel deltas",
                "Refresh token rotation spiked 180% on mobile API client v3.2",
            ],
            "confidence": 91,
            "concerns": [
                "No downstream API endpoint audit yet showing whether order history was scraped post-login.",
            ],
            "recommendation": "Revoke active refresh tokens for the 19 anomalous accounts and capture full API access logs.",
        },
        "threat_intel_output": {
            "agent_name": "Threat Intelligence Analyst",
            "findings": [
                "Distributed residential proxy pattern indicates automated credential stuffing (MITRE T1110.004).",
                "Legacy accounts lacking MFA represent the primary successful compromise vector.",
            ],
            "evidence": [
                "92 distributed residential IPs",
                "6 of the 19 affected accounts have MFA disabled",
            ],
            "confidence": 86,
            "concerns": [
                "The remaining 13 accounts bypassed MFA or used stale session tokens — investigate token replay.",
            ],
            "recommendation": "Apply adaptive rate limiting and bot challenge rules on /v2/auth/login.",
        },
        "impact_output": {
            "agent_name": "Service Impact & Capacity Analyst",
            "findings": [
                "2.1% login timeout rate is actively degrading customer sign-ins.",
                "Support queue jumped more than 5x in 20 minutes; checkout remains unaffected.",
            ],
            "evidence": [
                "2.1% of legitimate logins timed out",
                "Customer support queue grew from 12 to 67 open tickets",
            ],
            "confidence": 88,
            "concerns": [
                "Blanket IP blocking could lock out legitimate users behind shared carrier NATs.",
            ],
            "recommendation": "Deploy targeted WAF throttling first and prepare a brief customer status notice.",
        },
        "severity_output": {
            "severity": "HIGH",
            "confidence": 88,
            "rationale": "Confirmed unauthorized logins across 19 customer accounts plus active auth latency degradation warrants HIGH severity with urgent containment.",
            "key_risks": [
                "Account takeover leading to order-history exposure.",
                "Continued auth API saturation affecting legitimate sign-ins.",
            ],
        },
        "planner_output": {
            "preferred_coa_id": "COA-2",
            "courses_of_action": [
                {
                    "id": "COA-1",
                    "title": "Passive Rate-Limit Monitoring",
                    "objective": "Observe traffic pattern without challenging clients.",
                    "benefits": ["No false positives on legitimate logins"],
                    "risks": ["Continued account compromise and rising timeouts"],
                    "resources_needed": ["1 SOC analyst"],
                    "estimated_disruption": "Low",
                },
                {
                    "id": "COA-2",
                    "title": "Token Revocation + Adaptive WAF Challenge",
                    "objective": "Revoke sessions for 19 compromised accounts, enforce step-up challenge on /v2/auth/login, and force password reset.",
                    "benefits": ["Stops ongoing abuse quickly", "Restores Auth API latency", "Protects checkout"],
                    "risks": ["Minor friction for mobile users during challenge window"],
                    "resources_needed": ["SOC analyst", "API gateway admin", "Customer support lead"],
                    "estimated_disruption": "Medium",
                },
                {
                    "id": "COA-3",
                    "title": "Global Login Freeze & Forced MFA",
                    "objective": "Halt all logins until mandatory MFA is rolled out globally.",
                    "benefits": ["Eliminates password-only risk immediately"],
                    "risks": ["Severe customer outage and revenue loss"],
                    "resources_needed": ["Engineering", "Support", "Executive sign-off"],
                    "estimated_disruption": "High",
                },
            ],
        },
        "debate_output": {
            "agreements": [
                "Immediate revocation of the 19 compromised sessions is universally agreed.",
            ],
            "disagreements": [
                "Threat Intel flagged the 13 non-legacy accounts as potential token replay, which pure rate limiting alone would not fully fix.",
            ],
            "missing_evidence": [
                "Audit logs confirming whether personal data endpoints were accessed after the 19 logins.",
            ],
            "revised_conclusion": "Execute COA-2 while auditing refresh-token signing keys and post-login data access for all 19 accounts.",
        },
        "governance_output": {
            "verdict": "APPROVED",
            "policy_checks": [
                "Revoking flagged sessions and enabling WAF challenges align with pre-approved Tier-2 runbooks.",
                "Only masked billing addresses are accessible; no raw payment credentials exposed.",
            ],
            "data_privacy_risk": "Medium",
            "escalation_risk": "Low",
            "reasoning": "COA-2 falls within standard incident-response authority with low collateral impact; escalate to Privacy Officer only if post-login bulk data export is confirmed.",
        },
        "commander_brief": {
            "situation_summary": "A distributed credential stuffing wave hit /v2/auth/login with 48,200 requests, yielding 19 anomalous logins and a 7x increase in p95 auth latency.",
            "severity": "HIGH",
            "recommended_action": "Proceed with COA-2: revoke the 19 affected sessions, enable adaptive WAF challenge on login, force password resets, and verify refresh-token rotation integrity.",
            "residual_risks": [
                "Potential token replay on the 13 accounts where MFA status was enabled.",
                "Temporary login friction for mobile v3.2 users.",
            ],
            "confidence": 87,
            "required_human_decisions": [
                "Confirm whether to notify affected customers immediately or after access-log review.",
                "Prioritize mandatory MFA enforcement sprint for legacy enterprise accounts.",
            ],
        },
    },
    "cloud_exposure": {
        "telemetry_output": {
            "agent_name": "Log & Telemetry Analyst",
            "findings": [
                "Terraform hotfix at 10:12 UTC enabled public read ACL on analytics-exports-prod.",
                "3 external GET requests pulled customer-cohort-2026q3.parquet (42 MB).",
                "Static IAM key AKIA...9F2Q leaked in a public GitHub commit.",
            ],
            "evidence": [
                "3 external GET requests downloaded archive customer-cohort-2026q3.parquet (42 MB)",
                "Static CI access key AKIA...9F2Q appeared in a public GitHub commit 38 minutes ago",
            ],
            "confidence": 90,
            "concerns": [
                "Object-level CloudTrail logs should be checked for any additional reads prior to 10:12 UTC.",
            ],
            "recommendation": "Block public access on the bucket immediately and audit all CloudTrail events tied to AKIA...9F2Q.",
        },
        "threat_intel_output": {
            "agent_name": "Threat Intelligence Analyst",
            "findings": [
                "Automated GitHub scrapers typically harvest exposed AWS keys within minutes.",
                "Public bucket discovery plus leaked CI key creates compounding unauthorized access risk (MITRE T1552.001, T1530).",
            ],
            "evidence": [
                "Static CI access key leaked 38 minutes ago",
            ],
            "confidence": 84,
            "concerns": [
                "Assume the leaked IAM key is already compromised even if no abuse alert has fired yet.",
            ],
            "recommendation": "Rotate and deactivate AKIA...9F2Q immediately after issuing a scoped temporary replacement.",
        },
        "impact_output": {
            "agent_name": "Service Impact & Capacity Analyst",
            "findings": [
                "Customer-facing production application is isolated and unaffected.",
                "Hourly analytics ETL job depends on the exposed IAM user.",
                "Regulatory 72-hour notification clock applies if archive contains identifiable PII.",
            ],
            "evidence": [
                "Automated scanner revoked zero keys yet because production ETL depends on that IAM user",
                "Legal and DPO teams require notification assessment within 72 hours if PII is exposed",
            ],
            "confidence": 87,
            "concerns": [
                "Immediate key revocation pauses hourly analytics refreshes briefly until secret rotation completes.",
            ],
            "recommendation": "Coordinate a 15-minute ETL pause to rotate the key cleanly rather than leaving it live.",
        },
        "severity_output": {
            "severity": "HIGH",
            "confidence": 89,
            "rationale": "Confirmed external download of a 42 MB analytics export plus an active leaked AWS access key in a public repository creates acute data-exposure and cloud-takeover risk.",
            "key_risks": [
                "Abuse of leaked IAM key for broader cloud enumeration or exfiltration.",
                "Potential 72-hour regulatory breach notification obligation.",
            ],
        },
        "planner_output": {
            "preferred_coa_id": "COA-2",
            "courses_of_action": [
                {
                    "id": "COA-1",
                    "title": "Close Bucket Only, Defer Key Rotation",
                    "objective": "Revert Terraform ACL while keeping ETL uninterrupted.",
                    "benefits": ["No pause to hourly analytics refresh"],
                    "risks": ["Leaves compromised AWS key active in public repo"],
                    "resources_needed": ["Cloud engineer"],
                    "estimated_disruption": "Low",
                },
                {
                    "id": "COA-2",
                    "title": "Lock Bucket + Rotate Key + PII Inspection",
                    "objective": "Revert public ACL, deactivate AKIA...9F2Q, issue least-privilege short-lived role for ETL, and inspect downloaded Parquet schema.",
                    "benefits": ["Closes both exposure vectors immediately", "Minimal disruption (1 hourly refresh window)", "Supports 72h DPO assessment"],
                    "risks": ["Brief delay to one analytics dashboard cycle"],
                    "resources_needed": ["Cloud engineer", "Security analyst", "DPO liaison"],
                    "estimated_disruption": "Medium",
                },
                {
                    "id": "COA-3",
                    "title": "Suspend Entire Analytics Account",
                    "objective": "Quarantine AWS analytics account pending full audit.",
                    "benefits": ["Total isolation of analytics workloads"],
                    "risks": ["Unnecessary disruption to internal BI users"],
                    "resources_needed": ["Cloud architect", "Executive sign-off"],
                    "estimated_disruption": "High",
                },
            ],
        },
        "debate_output": {
            "agreements": [
                "Bucket ACL remediation and IAM key revocation are non-negotiable immediate actions.",
            ],
            "disagreements": [
                "No dispute on closing the bucket; minor debate on whether key rotation can wait for scheduled maintenance (Threat Intel strongly opposed).",
            ],
            "missing_evidence": [
                "Exact column schema of customer-cohort-2026q3.parquet to verify whether hashed emails constitute personal data.",
            ],
            "revised_conclusion": "Execute COA-2 immediately; delay to an internal ETL refresh is negligible compared to active key exploitation risk.",
        },
        "governance_output": {
            "verdict": "REQUIRES_HUMAN_REVIEW",
            "policy_checks": [
                "Confirmed external download triggers mandatory DPO/Legal 72-hour breach assessment workflow.",
                "Revoking an active production ETL credential requires service-owner sign-off.",
            ],
            "data_privacy_risk": "High",
            "escalation_risk": "Medium",
            "reasoning": "Because an external actor downloaded a dataset potentially containing hashed customer emails, human DPO review is required alongside credential rotation approval.",
        },
        "commander_brief": {
            "situation_summary": "A Terraform hotfix exposed analytics-exports-prod publicly (3 external downloads of a 42 MB export), and a static CI AWS access key was leaked in a public GitHub commit 38 minutes ago.",
            "severity": "HIGH",
            "recommended_action": "Approve COA-2: disable public bucket access, rotate AKIA...9F2Q immediately with a scoped short-lived role, and open a DPO schema review inside the 72-hour window.",
            "residual_risks": [
                "Downloaded Parquet file cannot be recalled from external hosts.",
                "Historical CloudTrail window must be verified for silent key use.",
            ],
            "confidence": 88,
            "required_human_decisions": [
                "Approve immediate revocation of AKIA...9F2Q (15-min ETL interruption).",
                "Initiate Legal/DPO review of customer-cohort-2026q3.parquet for 72-hour notification.",
            ],
        },
    },
}
