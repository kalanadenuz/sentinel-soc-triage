"""Lightweight SQLite audit trail and Markdown brief exporter."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from src.schemas import AuditRecord, StageTiming


def _ensure_db(db_path: str) -> Path:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                scenario_title TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                severity TEXT NOT NULL,
                governance_verdict TEXT NOT NULL,
                human_decision TEXT NOT NULL,
                reviewer_notes TEXT NOT NULL,
                total_duration_ms INTEGER NOT NULL,
                brief_summary TEXT NOT NULL,
                timings_json TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
    return path


def save_audit_record(db_path: str, record: AuditRecord) -> None:
    path = _ensure_db(db_path)
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO audit_runs (
                run_id, created_at, scenario_title, provider, model,
                severity, governance_verdict, human_decision, reviewer_notes,
                total_duration_ms, brief_summary, timings_json, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.run_id,
                record.created_at,
                record.scenario_title,
                record.provider,
                record.model,
                record.severity,
                record.governance_verdict,
                record.human_decision,
                record.reviewer_notes,
                record.total_duration_ms,
                record.brief_summary,
                json.dumps([t.model_dump() for t in record.timings]),
                record.payload_json,
            ),
        )


def list_audit_records(db_path: str, limit: int = 25) -> list[AuditRecord]:
    path = _ensure_db(db_path)
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()

    records: list[AuditRecord] = []
    for row in rows:
        timings_raw = json.loads(row["timings_json"] or "[]")
        records.append(
            AuditRecord(
                run_id=row["run_id"],
                created_at=row["created_at"],
                scenario_title=row["scenario_title"],
                provider=row["provider"],
                model=row["model"],
                severity=row["severity"],
                governance_verdict=row["governance_verdict"],
                human_decision=row["human_decision"],
                reviewer_notes=row["reviewer_notes"],
                total_duration_ms=row["total_duration_ms"],
                brief_summary=row["brief_summary"],
                timings=[StageTiming.model_validate(t) for t in timings_raw],
                payload_json=row["payload_json"],
            )
        )
    return records


def export_brief_markdown(state: dict, scenario_title: str, run_id: str) -> str:
    """Render a clean downloadable Markdown report for an incident triage run."""
    brief = state.get("commander_brief", {})
    gov = state.get("governance_output", {})
    sev = state.get("severity_output", {})
    debate = state.get("debate_output", {})
    planner = state.get("planner_output", {})

    lines = [
        f"# Incident Triage Brief: {scenario_title}",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Severity:** {sev.get('severity', 'UNKNOWN')} ({sev.get('confidence', 0)}% confidence)",
        f"- **Governance Verdict:** {gov.get('verdict', 'UNKNOWN')}",
        f"- **Human Decision:** {state.get('human_decision', 'Pending')}",
    ]
    if state.get("reviewer_notes"):
        lines.append(f"- **Reviewer Notes:** {state['reviewer_notes']}")

    lines += [
        "",
        "## Situation Summary",
        brief.get("situation_summary", ""),
        "",
        "## Recommended Action",
        brief.get("recommended_action", ""),
        "",
        "## Courses of Action",
    ]
    for coa in planner.get("courses_of_action", []):
        lines += [
            f"### {coa.get('id', 'COA')}: {coa.get('title', '')}",
            f"- **Objective:** {coa.get('objective', '')}",
            f"- **Disruption:** {coa.get('estimated_disruption', 'Medium')}",
            f"- **Risks:** {', '.join(coa.get('risks', []))}",
            f"- **Resources:** {', '.join(coa.get('resources_needed', []))}",
            "",
        ]

    lines += [
        "## Adversarial Review",
        debate.get("revised_conclusion", ""),
        "",
        "## Governance & Compliance",
        gov.get("reasoning", ""),
        "",
        "## Residual Risks",
    ]
    for risk in brief.get("residual_risks", []):
        lines.append(f"- {risk}")

    lines += ["", "## Required Human Decisions"]
    for item in brief.get("required_human_decisions", []):
        lines.append(f"- {item}")

    return "\n".join(lines).strip() + "\n"
