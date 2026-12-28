"""Eight specialized SOC agents mapped 1:1 to Lab 01."""

from __future__ import annotations

import json
from typing import Any

from src.llm import invoke_structured
from src.schemas import (
    CommanderBrief,
    DebateOutput,
    GovernanceOutput,
    GovernanceVerdict,
    PlannerOutput,
    SeverityLevel,
    SeverityOutput,
    SpecialistOutput,
    CourseOfAction,
)


def _fallback_specialist(name: str, err: str) -> SpecialistOutput:
    return SpecialistOutput(
        agent_name=name,
        findings=["Structured model response could not be parsed on retry."],
        evidence=[],
        confidence=30,
        concerns=[f"Parser fallback triggered: {err[:140]}"],
        recommendation="Review the raw incident report manually and re-run triage.",
    )


def run_telemetry_agent(llm: Any, report: str) -> tuple[dict, bool]:
    prompt = (
        "You are the Log & Telemetry Analyst in a SOC triage pipeline (parallel to ISR Officer).\n"
        "Analyze ONLY the telemetry, logs, authentication events, and network anomalies.\n"
        f"Incident Report:\n{report}\n\n"
        "Return concise bullet points, exact evidence quotes, confidence (0-100), concerns, and one recommendation. "
        'Set "agent_name" to "Log & Telemetry Analyst".'
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        SpecialistOutput,
        lambda err: _fallback_specialist("Log & Telemetry Analyst", err),
    )
    return out.model_dump(mode="json"), fb


def run_threat_intel_agent(llm: Any, report: str) -> tuple[dict, bool]:
    prompt = (
        "You are the Threat Intelligence Analyst in a SOC triage pipeline (parallel to Cyber Officer).\n"
        "Map suspicious behaviors to attacker tradecraft, MITRE ATT&CK techniques, IOCs, and adversary intent.\n"
        f"Incident Report:\n{report}\n\n"
        "Return concise bullet points, exact evidence quotes, confidence (0-100), concerns, and one recommendation. "
        'Set "agent_name" to "Threat Intelligence Analyst".'
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        SpecialistOutput,
        lambda err: _fallback_specialist("Threat Intelligence Analyst", err),
    )
    return out.model_dump(mode="json"), fb


def run_impact_agent(llm: Any, report: str) -> tuple[dict, bool]:
    prompt = (
        "You are the Service Impact & Capacity Analyst in a SOC triage pipeline (parallel to Logistics Officer).\n"
        "Assess affected services, backups/RPO, responder capacity, data sensitivity, and operational risk.\n"
        f"Incident Report:\n{report}\n\n"
        "Return concise bullet points, exact evidence quotes, confidence (0-100), concerns, and one recommendation. "
        'Set "agent_name" to "Service Impact & Capacity Analyst".'
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        SpecialistOutput,
        lambda err: _fallback_specialist("Service Impact & Capacity Analyst", err),
    )
    return out.model_dump(mode="json"), fb


def run_severity_agent(
    llm: Any,
    telemetry: dict,
    threat_intel: dict,
    impact: dict,
) -> tuple[dict, bool]:
    prompt = (
        "You are the Severity Triage Agent (equivalent to Threat Assessment Officer).\n"
        "Synthesize the three specialist outputs and assign severity: LOW, MEDIUM, HIGH, or CRITICAL.\n\n"
        f"Telemetry:\n{json.dumps(telemetry)}\n\n"
        f"Threat Intel:\n{json.dumps(threat_intel)}\n\n"
        f"Service Impact:\n{json.dumps(impact)}\n\n"
        "Provide rationale, confidence (0-100), and key_risks."
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        SeverityOutput,
        lambda err: SeverityOutput(
            severity=SeverityLevel.HIGH,
            confidence=40,
            rationale=f"Defaulted conservatively to HIGH after parse fallback ({err[:120]}).",
            key_risks=["Manual severity verification required."],
        ),
    )
    return out.model_dump(mode="json"), fb


def run_planner_agent(
    llm: Any,
    severity: dict,
    impact: dict,
    reviewer_notes: str = "",
) -> tuple[dict, bool]:
    notes_block = f"\nHuman Reviewer Revision Notes:\n{reviewer_notes}\n" if reviewer_notes else ""
    prompt = (
        "You are the Containment Planner (equivalent to Mission Planning Officer).\n"
        "Generate exactly 3 distinct Courses of Action (COA-1 low disruption, COA-2 balanced targeted containment, "
        "COA-3 aggressive isolation). Decision support only — no autonomous execution.\n\n"
        f"Severity Assessment:\n{json.dumps(severity)}\n\n"
        f"Service Impact:\n{json.dumps(impact)}\n"
        f"{notes_block}\n"
        "Set preferred_coa_id to the best balanced option."
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        PlannerOutput,
        lambda err: PlannerOutput(
            preferred_coa_id="COA-2",
            courses_of_action=[
                CourseOfAction(
                    id="COA-1",
                    title="Monitor and Preserve Telemetry",
                    objective="Collect additional evidence without active disruption.",
                    benefits=["No service outage"],
                    risks=["Threat may escalate"],
                    resources_needed=["SOC Tier-2 analyst"],
                    estimated_disruption="Low",
                ),
                CourseOfAction(
                    id="COA-2",
                    title="Targeted Containment",
                    objective="Isolate affected assets and rotate exposed credentials.",
                    benefits=["Limits blast radius while protecting core services"],
                    risks=[f"Parse fallback used ({err[:80]})"],
                    resources_needed=["SOC analyst", "Infrastructure engineer"],
                    estimated_disruption="Medium",
                ),
            ],
        ),
    )
    return out.model_dump(mode="json"), fb


def run_debate_agent(
    llm: Any,
    telemetry: dict,
    threat_intel: dict,
    severity: dict,
    planner: dict,
) -> tuple[dict, bool]:
    prompt = (
        "You are the Adversarial Reviewer conducting a structured internal debate.\n"
        "Challenge weak assumptions across specialists, surface disagreements, list missing evidence, "
        "and state a concise revised_conclusion.\n\n"
        f"Telemetry:\n{json.dumps(telemetry)}\n\n"
        f"Threat Intel:\n{json.dumps(threat_intel)}\n\n"
        f"Severity:\n{json.dumps(severity)}\n\n"
        f"Proposed Plan:\n{json.dumps(planner)}"
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        DebateOutput,
        lambda err: DebateOutput(
            agreements=["Specialists agree active investigation is warranted."],
            disagreements=[],
            missing_evidence=["Verify full raw logs before executing high-disruption containment."],
            revised_conclusion=f"Proceed carefully with preferred COA pending human review ({err[:80]}).",
        ),
    )
    return out.model_dump(mode="json"), fb


def run_governance_agent(
    llm: Any,
    severity: dict,
    planner: dict,
    debate: dict,
) -> tuple[dict, bool]:
    prompt = (
        "You are the Policy & Compliance Gate (equivalent to Governance Officer).\n"
        "Evaluate the proposed plan for policy compliance, data privacy/PII impact, and escalation risk.\n"
        "Output verdict as APPROVED (routine Tier-2 action) or REQUIRES_HUMAN_REVIEW "
        "(when CRITICAL/HIGH PII exposure, production credential rotation, or high disruption applies).\n\n"
        f"Severity:\n{json.dumps(severity)}\n\n"
        f"Plan:\n{json.dumps(planner)}\n\n"
        f"Debate Review:\n{json.dumps(debate)}"
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        GovernanceOutput,
        lambda err: GovernanceOutput(
            verdict=GovernanceVerdict.REQUIRES_HUMAN_REVIEW,
            policy_checks=["Mandatory human approval triggered due to conservative fallback."],
            data_privacy_risk="Medium",
            escalation_risk="Medium",
            reasoning=f"Unable to validate automated compliance check ({err[:100]}).",
        ),
    )
    return out.model_dump(mode="json"), fb


def run_commander_agent(
    llm: Any,
    report: str,
    severity: dict,
    planner: dict,
    debate: dict,
    governance: dict,
    human_decision: str,
    reviewer_notes: str,
) -> tuple[dict, bool]:
    prompt = (
        "You are the Incident Commander generating the final executive brief.\n"
        "Be concise, factual, and operational. Do not invent facts outside the inputs.\n\n"
        f"Report Summary:\n{report[:800]}\n\n"
        f"Severity:\n{json.dumps(severity)}\n\n"
        f"Plan:\n{json.dumps(planner)}\n\n"
        f"Debate:\n{json.dumps(debate)}\n\n"
        f"Governance:\n{json.dumps(governance)}\n\n"
        f"Human Decision: {human_decision}\n"
        f"Reviewer Notes: {reviewer_notes or 'None'}\n\n"
        "Return situation_summary, severity, recommended_action, residual_risks, confidence (0-100), and required_human_decisions."
    )
    out, fb = invoke_structured(
        llm,
        prompt,
        CommanderBrief,
        lambda err: CommanderBrief(
            situation_summary="Executive summary generated via fallback after response parsing issue.",
            severity=SeverityLevel(severity.get("severity", "HIGH")),
            recommended_action=debate.get("revised_conclusion", "Execute preferred COA with human oversight."),
            residual_risks=[f"Verify raw agent outputs ({err[:80]})."],
            confidence=int(severity.get("confidence", 50)),
            required_human_decisions=["Confirm final containment actions with on-call lead."],
        ),
    )
    return out.model_dump(mode="json"), fb
