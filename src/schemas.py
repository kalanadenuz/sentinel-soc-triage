"""Structured Pydantic v2 schemas for all agent outputs and audit records."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class GovernanceVerdict(str, Enum):
    APPROVED = "APPROVED"
    REQUIRES_HUMAN_REVIEW = "REQUIRES_HUMAN_REVIEW"


class SpecialistOutput(BaseModel):
    """Output contract shared by Telemetry, Threat Intel, and Service Impact agents."""

    agent_name: str
    findings: list[str] = Field(default_factory=list, description="Concise factual observations.")
    evidence: list[str] = Field(default_factory=list, description="Specific signals quoted from the input.")
    confidence: int = Field(ge=0, le=100, description="Confidence score from 0 to 100.")
    concerns: list[str] = Field(default_factory=list, description="Gaps, risks, or uncertainties.")
    recommendation: str = Field(description="Single actionable next step.")


class SeverityOutput(BaseModel):
    """Consolidated severity rating from the Threat Triage agent."""

    severity: SeverityLevel
    confidence: int = Field(ge=0, le=100)
    rationale: str
    key_risks: list[str] = Field(default_factory=list)


class CourseOfAction(BaseModel):
    """One proposed containment option."""

    id: str = Field(description="Short ID such as COA-1.")
    title: str
    objective: str
    benefits: list[str] = Field(default_factory=list)
    risks: list[str] = Field(default_factory=list)
    resources_needed: list[str] = Field(default_factory=list)
    estimated_disruption: Literal["Low", "Medium", "High"] = "Medium"


class PlannerOutput(BaseModel):
    """Three ranked Courses of Action."""

    courses_of_action: list[CourseOfAction] = Field(min_length=1, max_length=4)
    preferred_coa_id: str


class DebateOutput(BaseModel):
    """Adversarial review challenging assumptions before governance."""

    agreements: list[str] = Field(default_factory=list)
    disagreements: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    revised_conclusion: str


class GovernanceOutput(BaseModel):
    """Policy, privacy, and escalation gate."""

    verdict: GovernanceVerdict
    policy_checks: list[str] = Field(default_factory=list)
    data_privacy_risk: Literal["Low", "Medium", "High"] = "Medium"
    escalation_risk: Literal["Low", "Medium", "High"] = "Medium"
    reasoning: str


class CommanderBrief(BaseModel):
    """Final executive brief for the Incident Commander."""

    situation_summary: str
    severity: SeverityLevel
    recommended_action: str
    residual_risks: list[str] = Field(default_factory=list)
    confidence: int = Field(ge=0, le=100)
    required_human_decisions: list[str] = Field(default_factory=list)


class StageTiming(BaseModel):
    """Latency record for observability."""

    stage: str
    duration_ms: int
    status: Literal["ok", "fallback", "paused"] = "ok"


class AuditRecord(BaseModel):
    """Persisted record of one completed triage run."""

    run_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scenario_title: str
    provider: str
    model: str
    severity: str
    governance_verdict: str
    human_decision: str
    reviewer_notes: str = ""
    total_duration_ms: int
    brief_summary: str
    timings: list[StageTiming] = Field(default_factory=list)
    payload_json: str = ""
