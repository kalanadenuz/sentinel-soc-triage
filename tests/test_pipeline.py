"""Unit tests for Sentinel SOC triage schemas, graph flow, HITL pause/resume, and audit log."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from langgraph.checkpoint.memory import MemorySaver

from src.audit import export_brief_markdown, list_audit_records, save_audit_record
from src.config import Provider, RuntimeConfig
from src.graph import build_triage_graph
from src.llm import _extract_json_object
from src.scenarios import SCENARIOS
from src.schemas import AuditRecord, GovernanceVerdict


class _FakeLLMResponse:
    def __init__(self, content: str):
        self.content = content


class _CapturingFakeLLM:
    """Deterministic fake LLM that echoes which report it received so we can assert zero leakage."""

    def __init__(self):
        self.prompts: list[str] = []

    def invoke(self, prompt: str) -> _FakeLLMResponse:
        self.prompts.append(prompt)
        if prompt.startswith("You are the Log & Telemetry Analyst"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "agent_name": "Log & Telemetry Analyst",
                        "findings": ["Parsed uploaded report telemetry."],
                        "evidence": ["Captured from uploaded file"],
                        "confidence": 82,
                        "concerns": ["Synthetic test run"],
                        "recommendation": "Verify logs.",
                    }
                )
            )
        if prompt.startswith("You are the Threat Intelligence Analyst"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "agent_name": "Threat Intelligence Analyst",
                        "findings": ["Mapped uploaded indicators."],
                        "evidence": ["Captured from uploaded file"],
                        "confidence": 79,
                        "concerns": [],
                        "recommendation": "Check IOCs.",
                    }
                )
            )
        if prompt.startswith("You are the Service Impact & Capacity Analyst"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "agent_name": "Service Impact & Capacity Analyst",
                        "findings": ["Assessed uploaded impact."],
                        "evidence": ["Captured from uploaded file"],
                        "confidence": 84,
                        "concerns": [],
                        "recommendation": "Alert service owner.",
                    }
                )
            )
        if prompt.startswith("You are the Severity Triage Agent"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "severity": "HIGH",
                        "confidence": 82,
                        "rationale": "Evaluated uploaded report.",
                        "key_risks": ["Risk from uploaded report"],
                    }
                )
            )
        if prompt.startswith("You are the Containment Planner"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "preferred_coa_id": "COA-2",
                        "courses_of_action": [
                            {
                                "id": "COA-1",
                                "title": "Monitor",
                                "objective": "Watch closely.",
                                "benefits": ["No outage"],
                                "risks": ["Exposure"],
                                "resources_needed": ["SOC"],
                                "estimated_disruption": "Low",
                            },
                            {
                                "id": "COA-2",
                                "title": "Targeted Containment",
                                "objective": "Contain affected component.",
                                "benefits": ["Balanced"],
                                "risks": ["Brief friction"],
                                "resources_needed": ["SOC", "Ops"],
                                "estimated_disruption": "Medium",
                            },
                            {
                                "id": "COA-3",
                                "title": "Full Isolation",
                                "objective": "Isolate segment.",
                                "benefits": ["Max containment"],
                                "risks": ["Outage"],
                                "resources_needed": ["IR Team"],
                                "estimated_disruption": "High",
                            },
                        ],
                    }
                )
            )
        if prompt.startswith("You are the Adversarial Reviewer"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "agreements": ["Containment needed"],
                        "disagreements": [],
                        "missing_evidence": ["Raw packet capture"],
                        "revised_conclusion": "Proceed with COA-2.",
                    }
                )
            )
        if prompt.startswith("You are the Policy & Compliance Gate"):
            return _FakeLLMResponse(
                json.dumps(
                    {
                        "verdict": "APPROVED",
                        "policy_checks": ["Routine test"],
                        "data_privacy_risk": "Low",
                        "escalation_risk": "Low",
                        "reasoning": "Approved for automated test.",
                    }
                )
            )
        return _FakeLLMResponse(
            json.dumps(
                {
                    "situation_summary": "Summary of uploaded report.",
                    "severity": "HIGH",
                    "recommended_action": "Execute COA-2.",
                    "residual_risks": ["Verify post-containment"],
                    "confidence": 82,
                    "required_human_decisions": ["Confirm closure"],
                }
            )
        )


def test_extract_json_handles_fences_and_prose():
    raw = 'Here is the result:\n```json\n{"severity": "HIGH", "confidence": 85}\n```'
    assert _extract_json_object(raw) == {"severity": "HIGH", "confidence": 85}


def test_demo_graph_pauses_when_human_review_required():
    cfg = RuntimeConfig(provider=Provider.DEMO, model="cached-sample-v1")
    saver = MemorySaver()
    graph = build_triage_graph(cfg, checkpointer=saver)
    thread = {"configurable": {"thread_id": "test-pause-1"}}

    graph.invoke(
        {
            "run_id": "test-pause-1",
            "scenario_key": "lateral_movement",
            "scenario_title": SCENARIOS["lateral_movement"]["title"],
            "report": SCENARIOS["lateral_movement"]["report"],
            "timings": [],
            "fallback_stages": [],
            "revision_count": 0,
        },
        config=thread,
    )
    snap = graph.get_state(thread)
    assert "human_gate" in snap.next
    assert snap.values["governance_output"]["verdict"] == GovernanceVerdict.REQUIRES_HUMAN_REVIEW.value

    # Resume after human approval
    graph.update_state(
        thread,
        {"human_decision": "Approved", "reviewer_notes": "Isolate workstation first."},
        as_node="human_gate",
    )
    graph.invoke(None, config=thread)
    final_snap = graph.get_state(thread)
    assert final_snap.next == ()
    assert final_snap.values["commander_brief"]["severity"] == "CRITICAL"


def test_demo_graph_auto_approves_routine_scenario():
    cfg = RuntimeConfig(provider=Provider.DEMO, model="cached-sample-v1")
    saver = MemorySaver()
    graph = build_triage_graph(cfg, checkpointer=saver)
    thread = {"configurable": {"thread_id": "test-auto-1"}}

    graph.invoke(
        {
            "run_id": "test-auto-1",
            "scenario_key": "credential_stuffing",
            "scenario_title": SCENARIOS["credential_stuffing"]["title"],
            "report": SCENARIOS["credential_stuffing"]["report"],
            "timings": [],
            "fallback_stages": [],
            "revision_count": 0,
        },
        config=thread,
    )
    snap = graph.get_state(thread)
    assert snap.next == ()
    assert snap.values["governance_output"]["verdict"] == GovernanceVerdict.APPROVED.value
    assert "commander_brief" in snap.values


def test_audit_persistence_and_markdown_export(tmp_path: Path):
    db = str(tmp_path / "audit.db")
    rec = AuditRecord(
        run_id="run-123",
        scenario_title="Test Incident",
        provider="demo",
        model="cached-sample-v1",
        severity="HIGH",
        governance_verdict="APPROVED",
        human_decision="Auto-approved",
        total_duration_ms=420,
        brief_summary="Summary text",
    )
    save_audit_record(db, rec)
    loaded = list_audit_records(db, limit=5)
    assert len(loaded) == 1
    assert loaded[0].run_id == "run-123"

    md = export_brief_markdown(
        {
            "severity_output": {"severity": "HIGH", "confidence": 80},
            "governance_output": {"verdict": "APPROVED", "reasoning": "Safe."},
            "commander_brief": {
                "situation_summary": "Spike detected.",
                "recommended_action": "Throttle login endpoint.",
                "residual_risks": ["Minor friction"],
                "required_human_decisions": ["Review MFA rollout"],
            },
            "planner_output": {"courses_of_action": []},
            "debate_output": {"revised_conclusion": "Proceed."},
        },
        "Test Incident",
        "run-123",
    )
    assert "# Incident Triage Brief: Test Incident" in md
    assert "Throttle login endpoint." in md


def test_demo_mode_rejects_uploaded_report_instead_of_faking_scenario():
    cfg = RuntimeConfig(provider=Provider.DEMO, model="cached-sample-v1")
    graph = build_triage_graph(cfg, checkpointer=MemorySaver())
    with pytest.raises(ValueError, match="Demo mode only supports built-in cached scenarios"):
        graph.invoke(
            {
                "run_id": "test-upload-demo",
                "scenario_key": "__uploaded__",
                "scenario_title": "custom.txt",
                "report": "Custom incident content",
                "timings": [],
                "fallback_stages": [],
                "revision_count": 0,
            },
            config={"configurable": {"thread_id": "test-upload-demo"}},
        )


def test_all_sample_reports_flow_through_live_pipeline_without_scenario_leakage(monkeypatch):
    import src.graph as graph_mod

    fake_llm = _CapturingFakeLLM()
    monkeypatch.setattr(graph_mod, "build_chat_model", lambda _cfg: fake_llm)

    sample_dir = Path(__file__).resolve().parent.parent / "sample_reports"
    report_files = sorted(sample_dir.iterdir())
    assert len(report_files) == 5

    cfg = RuntimeConfig(provider=Provider.OLLAMA, model="llama3:latest")
    for path in report_files:
        text = path.read_text(encoding="utf-8")
        fake_llm.prompts.clear()
        saver = MemorySaver()
        graph = build_triage_graph(cfg, checkpointer=saver)
        tid = f"upload-{path.stem}"
        graph.invoke(
            {
                "run_id": tid,
                "scenario_key": "__uploaded__",
                "scenario_title": path.name,
                "report": text,
                "timings": [],
                "fallback_stages": [],
                "revision_count": 0,
            },
            config={"configurable": {"thread_id": tid}},
        )
        snap = graph.get_state({"configurable": {"thread_id": tid}})
        assert snap.next == ()
        assert snap.values["scenario_title"] == path.name
        assert snap.values["fallback_stages"] == []
        # Confirm the actual uploaded report text reached the LLM prompts (and NOT lateral_movement boilerplate)
        marker = text.splitlines()[1] if len(text.splitlines()) > 1 else text[:40]
        assert any(marker in p for p in fake_llm.prompts), f"{path.name} marker missing from LLM prompts"
        assert not any("FIN-WKSTN-042" in p for p in fake_llm.prompts), f"Built-in scenario leaked into {path.name}"
