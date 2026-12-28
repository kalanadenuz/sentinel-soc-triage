"""LangGraph workflow with parallel fan-out, adversarial debate, and human-in-the-loop gate."""

from __future__ import annotations

import concurrent.futures
import time
from typing import TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph

from src.agents import (
    run_commander_agent,
    run_debate_agent,
    run_governance_agent,
    run_impact_agent,
    run_planner_agent,
    run_severity_agent,
    run_telemetry_agent,
    run_threat_intel_agent,
)
from src.config import Provider, RuntimeConfig
from src.llm import build_chat_model
from src.scenarios import DEMO_RESULTS
from src.schemas import GovernanceVerdict


class TriageState(TypedDict, total=False):
    run_id: str
    scenario_key: str
    scenario_title: str
    report: str
    telemetry_output: dict
    threat_intel_output: dict
    impact_output: dict
    severity_output: dict
    planner_output: dict
    debate_output: dict
    governance_output: dict
    commander_brief: dict
    human_decision: str
    reviewer_notes: str
    revision_count: int
    timings: list[dict]
    fallback_stages: list[str]
    needs_human_review: bool


def _append_timing(state: TriageState, stage: str, elapsed_ms: int, status: str) -> list[dict]:
    existing = list(state.get("timings", []))
    existing.append({"stage": stage, "duration_ms": elapsed_ms, "status": status})
    return existing


def _append_fallback(state: TriageState, stage: str, used: bool) -> list[str]:
    existing = list(state.get("fallback_stages", []))
    if used and stage not in existing:
        existing.append(stage)
    return existing


def build_triage_graph(config: RuntimeConfig, checkpointer: MemorySaver | None = None):
    """Compile the SOC triage LangGraph workflow for the given provider config."""
    is_demo = config.provider == Provider.DEMO
    llm = None if is_demo else build_chat_model(config)

    def _demo_payload(state: TriageState) -> dict:
        key = state.get("scenario_key", "")
        if key not in DEMO_RESULTS:
            raise ValueError(
                "Demo mode only supports built-in cached scenarios. "
                "Switch to Ollama, Groq, Gemini, or OpenRouter to analyze custom uploaded reports."
            )
        return DEMO_RESULTS[key]

    def parallel_intel(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            demo = _demo_payload(state)
            time.sleep(0.18)
            elapsed = int((time.perf_counter() - t0) * 1000)
            return {
                "telemetry_output": demo["telemetry_output"],
                "threat_intel_output": demo["threat_intel_output"],
                "impact_output": demo["impact_output"],
                "timings": _append_timing(state, "parallel_intel", elapsed, "ok"),
                "fallback_stages": list(state.get("fallback_stages", [])),
            }

        report = state["report"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            f_tel = executor.submit(run_telemetry_agent, llm, report)
            f_int = executor.submit(run_threat_intel_agent, llm, report)
            f_imp = executor.submit(run_impact_agent, llm, report)
            tel_out, tel_fb = f_tel.result()
            int_out, int_fb = f_int.result()
            imp_out, imp_fb = f_imp.result()

        elapsed = int((time.perf_counter() - t0) * 1000)
        any_fb = tel_fb or int_fb or imp_fb
        return {
            "telemetry_output": tel_out,
            "threat_intel_output": int_out,
            "impact_output": imp_out,
            "timings": _append_timing(
                state, "parallel_intel", elapsed, "fallback" if any_fb else "ok"
            ),
            "fallback_stages": _append_fallback(state, "parallel_intel", any_fb),
        }

    def severity(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            out = _demo_payload(state)["severity_output"]
            time.sleep(0.1)
            elapsed = int((time.perf_counter() - t0) * 1000)
            return {
                "severity_output": out,
                "timings": _append_timing(state, "severity", elapsed, "ok"),
            }
        out, fb = run_severity_agent(
            llm,
            state["telemetry_output"],
            state["threat_intel_output"],
            state["impact_output"],
        )
        elapsed = int((time.perf_counter() - t0) * 1000)
        return {
            "severity_output": out,
            "timings": _append_timing(state, "severity", elapsed, "fallback" if fb else "ok"),
            "fallback_stages": _append_fallback(state, "severity", fb),
        }

    def planner(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            out = _demo_payload(state)["planner_output"]
            time.sleep(0.12)
            elapsed = int((time.perf_counter() - t0) * 1000)
            return {
                "planner_output": out,
                "timings": _append_timing(state, "planner", elapsed, "ok"),
            }
        out, fb = run_planner_agent(
            llm,
            state["severity_output"],
            state["impact_output"],
            state.get("reviewer_notes", ""),
        )
        elapsed = int((time.perf_counter() - t0) * 1000)
        return {
            "planner_output": out,
            "timings": _append_timing(state, "planner", elapsed, "fallback" if fb else "ok"),
            "fallback_stages": _append_fallback(state, "planner", fb),
        }

    def debate(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            out = _demo_payload(state)["debate_output"]
            time.sleep(0.12)
            elapsed = int((time.perf_counter() - t0) * 1000)
            return {
                "debate_output": out,
                "timings": _append_timing(state, "debate", elapsed, "ok"),
            }
        out, fb = run_debate_agent(
            llm,
            state["telemetry_output"],
            state["threat_intel_output"],
            state["severity_output"],
            state["planner_output"],
        )
        elapsed = int((time.perf_counter() - t0) * 1000)
        return {
            "debate_output": out,
            "timings": _append_timing(state, "debate", elapsed, "fallback" if fb else "ok"),
            "fallback_stages": _append_fallback(state, "debate", fb),
        }

    def governance(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            out = _demo_payload(state)["governance_output"]
            time.sleep(0.1)
            elapsed = int((time.perf_counter() - t0) * 1000)
            verdict = out.get("verdict", GovernanceVerdict.REQUIRES_HUMAN_REVIEW.value)
            needs_review = verdict == GovernanceVerdict.REQUIRES_HUMAN_REVIEW.value
            return {
                "governance_output": out,
                "needs_human_review": needs_review,
                "human_decision": state.get("human_decision")
                or ("Pending review" if needs_review else "Auto-approved"),
                "timings": _append_timing(
                    state, "governance", elapsed, "paused" if needs_review else "ok"
                ),
            }
        out, fb = run_governance_agent(
            llm,
            state["severity_output"],
            state["planner_output"],
            state["debate_output"],
        )
        elapsed = int((time.perf_counter() - t0) * 1000)
        verdict = out.get("verdict", GovernanceVerdict.REQUIRES_HUMAN_REVIEW.value)
        needs_review = verdict == GovernanceVerdict.REQUIRES_HUMAN_REVIEW.value
        return {
            "governance_output": out,
            "needs_human_review": needs_review,
            "human_decision": state.get("human_decision")
            or ("Pending review" if needs_review else "Auto-approved"),
            "timings": _append_timing(
                state, "governance", elapsed, "fallback" if fb else ("paused" if needs_review else "ok")
            ),
            "fallback_stages": _append_fallback(state, "governance", fb),
        }

    def human_gate(state: TriageState) -> dict:
        """Pause point before commander brief when governance requires human sign-off."""
        return {
            "human_decision": state.get("human_decision", "Approved"),
            "reviewer_notes": state.get("reviewer_notes", ""),
        }

    def commander(state: TriageState) -> dict:
        t0 = time.perf_counter()
        if is_demo:
            out = _demo_payload(state)["commander_brief"]
            time.sleep(0.12)
            elapsed = int((time.perf_counter() - t0) * 1000)
            return {
                "commander_brief": out,
                "timings": _append_timing(state, "commander", elapsed, "ok"),
            }
        out, fb = run_commander_agent(
            llm,
            state["report"],
            state["severity_output"],
            state["planner_output"],
            state["debate_output"],
            state["governance_output"],
            state.get("human_decision", "Approved"),
            state.get("reviewer_notes", ""),
        )
        elapsed = int((time.perf_counter() - t0) * 1000)
        return {
            "commander_brief": out,
            "timings": _append_timing(state, "commander", elapsed, "fallback" if fb else "ok"),
            "fallback_stages": _append_fallback(state, "commander", fb),
        }

    def route_after_governance(state: TriageState) -> str:
        if state.get("needs_human_review"):
            return "human_gate"
        return "commander"

    def route_after_human_gate(state: TriageState) -> str:
        decision = (state.get("human_decision") or "").lower()
        revisions = int(state.get("revision_count", 0))
        if decision == "revise" and revisions < 2:
            return "planner"
        return "commander"

    builder = StateGraph(TriageState)
    builder.add_node("parallel_intel", parallel_intel)
    builder.add_node("severity", severity)
    builder.add_node("planner", planner)
    builder.add_node("debate", debate)
    builder.add_node("governance", governance)
    builder.add_node("human_gate", human_gate)
    builder.add_node("commander", commander)

    builder.set_entry_point("parallel_intel")
    builder.add_edge("parallel_intel", "severity")
    builder.add_edge("severity", "planner")
    builder.add_edge("planner", "debate")
    builder.add_edge("debate", "governance")
    builder.add_conditional_edges(
        "governance",
        route_after_governance,
        {"human_gate": "human_gate", "commander": "commander"},
    )
    builder.add_conditional_edges(
        "human_gate",
        route_after_human_gate,
        {"planner": "planner", "commander": "commander"},
    )
    builder.add_edge("commander", END)

    saver = checkpointer or MemorySaver()
    return builder.compile(checkpointer=saver, interrupt_before=["human_gate"])
