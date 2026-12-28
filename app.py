"""Sentinel — Multi-Agent SOC Incident Triage Copilot.

Run locally:
    streamlit run app.py
"""

from __future__ import annotations

import html
import json
import uuid

import streamlit as st
from langgraph.checkpoint.memory import MemorySaver

from src.audit import export_brief_markdown, list_audit_records, save_audit_record
from src.config import (
    DEFAULT_MODELS,
    PROVIDER_LABELS,
    Provider,
    detect_default_provider,
    load_config,
)
from src.graph import build_triage_graph
from src.scenarios import SCENARIOS
from src.schemas import AuditRecord, StageTiming

# ── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Sentinel — SOC Triage",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Graphite dark theme & unslopped tokens ───────────────────────────────────
st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --bg-sidebar: #0f0f10;
  --bg-page: #141415;
  --bg-card: #19191b;
  --bg-raised: #232325;
  --hairline: rgba(237, 237, 237, 0.08);
  --hairline-strong: rgba(237, 237, 237, 0.14);
  --text-primary: #ededed;
  --text-secondary: #a1a1a6;
  --text-muted: #85858b;
  --accent: #60a5fa;
  --ok: #4cc38a;
  --warn: #d99b38;
  --danger: #e5484d;
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}

html, body, [class*="css"] {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  color: var(--text-primary);
}

.stApp {
  background-color: var(--bg-page);
}

section[data-testid="stSidebar"] {
  background-color: var(--bg-sidebar);
  border-right: 1px solid var(--hairline);
}

section[data-testid="stSidebar"] > div {
  padding-top: 24px;
}

.block-container {
  max-width: 1280px;
  padding: 28px 32px 48px 32px;
}

header[data-testid="stHeader"] {
  background: transparent;
}

/* Header */
.s-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding-bottom: 20px;
  margin-bottom: 24px;
  border-bottom: 1px solid var(--hairline);
}
.s-brand {
  display: flex;
  align-items: baseline;
  gap: 12px;
}
.s-wordmark {
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--text-primary);
}
.s-sub {
  font-size: 13px;
  color: var(--text-muted);
}
.s-status {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: 'JetBrains Mono', monospace;
  font-size: 12px;
  color: var(--text-secondary);
}
.s-dot {
  width: 8px;
  height: 8px;
  border-radius: 9999px;
  display: inline-block;
  flex-shrink: 0;
}

/* Stat cards */
.s-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
@media (max-width: 900px) {
  .s-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.s-kpi {
  background: var(--bg-card);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  padding: 16px 20px;
}
.s-kpi-label {
  font-size: 12px;
  color: var(--text-muted);
  margin-bottom: 8px;
}
.s-kpi-value {
  font-size: 22px;
  font-weight: 500;
  color: var(--text-primary);
  font-variant-numeric: tabular-nums;
  display: flex;
  align-items: center;
  gap: 8px;
  line-height: 1.2;
}
.s-kpi-meta {
  font-family: 'JetBrains Mono', monospace;
  font-size: 12px;
  color: var(--text-secondary);
  margin-top: 6px;
}

/* Pipeline timeline bar */
.s-panel {
  background: var(--bg-card);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 20px;
}
.s-panel-title {
  font-size: 14px;
  font-weight: 500;
  color: var(--text-primary);
  margin-bottom: 4px;
}
.s-panel-caption {
  font-size: 13px;
  color: var(--text-muted);
  margin-bottom: 16px;
}
.s-stage-row {
  display: grid;
  grid-template-columns: 152px 1fr 76px;
  align-items: center;
  gap: 12px;
  margin-bottom: 10px;
}
.s-stage-row:last-child { margin-bottom: 0; }
.s-stage-name {
  font-size: 13px;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  gap: 8px;
}
.s-bar-track {
  height: 8px;
  background: var(--bg-raised);
  border-radius: 4px;
  overflow: hidden;
}
.s-bar-fill {
  height: 100%;
  border-radius: 4px;
  background: var(--accent);
  transition: opacity 160ms var(--ease);
}
.s-stage-ms {
  font-family: 'JetBrains Mono', monospace;
  font-size: 12px;
  color: var(--text-muted);
  text-align: right;
  font-variant-numeric: tabular-nums;
}

/* Governance gate */
.s-gate {
  background: var(--bg-card);
  border: 1px solid rgba(217, 155, 56, 0.35);
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 20px;
}

/* Content cards */
.s-card {
  background: var(--bg-card);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 12px;
}
.s-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.s-card-title {
  font-size: 14px;
  font-weight: 500;
  color: var(--text-primary);
}
.s-mono-meta {
  font-family: 'JetBrains Mono', monospace;
  font-size: 12px;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}
.s-body {
  font-size: 14px;
  line-height: 1.55;
  color: var(--text-secondary);
  margin: 0;
}
.s-list {
  margin: 8px 0 0 0;
  padding-left: 18px;
  color: var(--text-secondary);
  font-size: 13px;
  line-height: 1.55;
}
.s-list li { margin-bottom: 4px; }
.s-divider {
  border-top: 1px solid var(--hairline);
  margin: 14px 0;
}

/* Empty state */
.s-empty {
  background: var(--bg-card);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  padding: 40px 28px;
  max-width: 680px;
}
.s-empty h2 {
  font-size: 20px;
  font-weight: 500;
  margin: 0 0 8px 0;
  color: var(--text-primary);
}
.s-empty p {
  font-size: 14px;
  color: var(--text-secondary);
  line-height: 1.55;
  margin: 0;
}

/* Buttons */
div.stButton > button[kind="primary"] {
  background-color: #ededed;
  color: #141415;
  border: 1px solid #ededed;
  border-radius: 8px;
  font-weight: 500;
  height: 36px;
  transition: background-color 140ms var(--ease), opacity 140ms var(--ease);
}
div.stButton > button[kind="primary"]:hover {
  background-color: #ffffff;
  color: #141415;
  border-color: #ffffff;
}
div.stButton > button[kind="secondary"] {
  background-color: var(--bg-raised);
  color: var(--text-primary);
  border: 1px solid var(--hairline-strong);
  border-radius: 8px;
  font-weight: 500;
  height: 36px;
}
div.stDownloadButton > button {
  background-color: var(--bg-raised);
  color: var(--text-primary);
  border: 1px solid var(--hairline-strong);
  border-radius: 8px;
  font-weight: 500;
  height: 36px;
}

/* Inputs & tabs */
textarea, input[type="text"], input[type="password"] {
  background-color: var(--bg-raised) !important;
  color: var(--text-primary) !important;
  border: 1px solid var(--hairline-strong) !important;
  border-radius: 8px !important;
  font-family: 'Inter', sans-serif !important;
}
div[data-baseweb="tab-list"] {
  gap: 20px;
  border-bottom: 1px solid var(--hairline);
  margin-bottom: 16px;
}
button[data-baseweb="tab"] {
  font-size: 13px !important;
  font-weight: 500 !important;
  color: var(--text-muted) !important;
  padding: 8px 0 !important;
}
button[data-baseweb="tab"][aria-selected="true"] {
  color: var(--text-primary) !important;
}
</style>
""",
    unsafe_allow_html=True,
)


# ── Helpers ──────────────────────────────────────────────────────────────────
STAGE_LABELS = {
    "parallel_intel": "Parallel triage",
    "severity": "Severity scoring",
    "planner": "Containment plan",
    "debate": "Adversarial review",
    "governance": "Governance gate",
    "commander": "Commander brief",
}


def _esc(text: object) -> str:
    return html.escape(str(text))


def _sev_color(severity: str) -> str:
    return {
        "CRITICAL": "#e5484d",
        "HIGH": "#d99b38",
        "MEDIUM": "#60a5fa",
        "LOW": "#4cc38a",
    }.get(severity.upper(), "#85858b")


def _verdict_color(verdict: str) -> str:
    if verdict == "APPROVED":
        return "#4cc38a"
    if verdict == "REQUIRES_HUMAN_REVIEW":
        return "#d99b38"
    return "#85858b"


def _persist_run(db_path: str, state: dict, config_provider: str, config_model: str) -> None:
    timings_raw = state.get("timings", [])
    total_ms = sum(int(t.get("duration_ms", 0)) for t in timings_raw)
    sev = state.get("severity_output", {})
    gov = state.get("governance_output", {})
    brief = state.get("commander_brief", {})

    record = AuditRecord(
        run_id=state["run_id"],
        scenario_title=state.get("scenario_title", "Custom incident"),
        provider=config_provider,
        model=config_model,
        severity=sev.get("severity", "UNKNOWN"),
        governance_verdict=gov.get("verdict", "UNKNOWN"),
        human_decision=state.get("human_decision", "Completed"),
        reviewer_notes=state.get("reviewer_notes", ""),
        total_duration_ms=total_ms,
        brief_summary=brief.get("situation_summary", ""),
        timings=[StageTiming.model_validate(t) for t in timings_raw],
        payload_json=json.dumps(state),
    )
    save_audit_record(db_path, record)


# ── Session state ────────────────────────────────────────────────────────────
if "checkpointer" not in st.session_state:
    st.session_state.checkpointer = MemorySaver()
if "active_state" not in st.session_state:
    st.session_state.active_state = None
if "active_thread_id" not in st.session_state:
    st.session_state.active_thread_id = None
if "paused_for_review" not in st.session_state:
    st.session_state.paused_for_review = False
if "active_config" not in st.session_state:
    st.session_state.active_config = None


# ── Sidebar controls ─────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="s-wordmark" style="margin-bottom:4px;">Sentinel</div>', unsafe_allow_html=True)
    st.markdown('<div class="s-sub" style="margin-bottom:24px;">Incident triage workbench</div>', unsafe_allow_html=True)

    default_provider = detect_default_provider()
    provider_options = list(Provider)
    default_idx = provider_options.index(default_provider)
    selected_provider: Provider = st.selectbox(
        "Model provider",
        options=provider_options,
        index=default_idx,
        format_func=lambda p: PROVIDER_LABELS[p],
    )

    model_input = ""
    api_key_input = ""
    if selected_provider != Provider.DEMO:
        model_input = st.text_input(
            "Model",
            value=DEFAULT_MODELS[selected_provider],
            help="Override the default model identifier for the selected provider.",
        )
    if selected_provider in (Provider.GROQ, Provider.GEMINI, Provider.OPENROUTER):
        api_key_input = st.text_input(
            "API key (optional override)",
            type="password",
            help="Uses environment variables or Streamlit secrets if left blank.",
        )

    config = load_config(
        provider_override=selected_provider.value,
        model_override=model_input,
        api_key_override=api_key_input,
    )

    st.markdown('<div class="s-divider"></div>', unsafe_allow_html=True)

    uploaded = st.file_uploader(
        "Upload log or report",
        type=["txt", "json", "csv", "log", "md"],
        help="When attached, overrides the built-in scenario selector.",
    )
    uploaded_text = ""
    has_upload = uploaded is not None
    if has_upload:
        uploaded_text = uploaded.read().decode("utf-8", errors="replace")
        st.caption(f"Using uploaded file: {uploaded.name}")

    scenario_key = st.selectbox(
        "Built-in scenario",
        options=list(SCENARIOS.keys()),
        disabled=has_upload,
        format_func=lambda k: f"{SCENARIOS[k]['tag']} · {SCENARIOS[k]['title']}",
    )

    if selected_provider == Provider.DEMO and has_upload:
        st.warning(
            "Demo mode only serves cached built-in scenarios. "
            "Switch to Ollama, Groq, Gemini, or OpenRouter to analyze this uploaded file."
        )

    run_clicked = st.button("Run triage", type="primary", width="stretch")

    st.markdown('<div class="s-divider"></div>', unsafe_allow_html=True)
    st.markdown(
        f'<div class="s-mono-meta">Provider: {_esc(config.provider.value)}<br>Model: {_esc(config.model)}</div>',
        unsafe_allow_html=True,
    )


# ── Header ───────────────────────────────────────────────────────────────────
header_status_color = "#85858b"
header_status_text = "Idle"
if st.session_state.paused_for_review:
    header_status_color = "#d99b38"
    header_status_text = "Awaiting human review"
elif st.session_state.active_state is not None:
    header_status_color = "#4cc38a"
    header_status_text = f"Completed · {st.session_state.active_state.get('run_id', '')}"

st.markdown(
    f"""
<div class="s-header">
  <div class="s-brand">
    <span class="s-wordmark">Sentinel</span>
    <span class="s-sub">Multi-agent SOC triage</span>
  </div>
  <div class="s-status">
    <span class="s-dot" style="background:{header_status_color};"></span>
    <span>{_esc(header_status_text)}</span>
  </div>
</div>
""",
    unsafe_allow_html=True,
)


# ── Incident input expander ──────────────────────────────────────────────────
if has_upload:
    active_scenario_key = "__uploaded__"
    default_report = uploaded_text
    scenario_title = uploaded.name
    input_key = f"report_input_upload_{uploaded.name}_{uploaded.size}"
    input_label = f"Incident report input · {uploaded.name}"
else:
    active_scenario_key = scenario_key
    selected_scenario = SCENARIOS[scenario_key]
    default_report = selected_scenario["report"]
    scenario_title = selected_scenario["title"]
    input_key = f"report_input_{scenario_key}"
    input_label = f"Incident report input · {selected_scenario['tag']}"

with st.expander(input_label, expanded=has_upload or st.session_state.active_state is None):
    report_text = st.text_area(
        "Raw telemetry and alert context",
        value=default_report,
        height=200,
        key=input_key,
        label_visibility="collapsed",
    )


# ── Execute graph ────────────────────────────────────────────────────────────
if run_clicked:
    if not report_text.strip():
        st.error("Provide an incident report before running triage.")
    elif config.provider == Provider.DEMO and has_upload:
        st.error(
            "Demo mode only supports built-in cached scenarios. "
            "Select Ollama, Groq, Gemini, or OpenRouter to analyze your uploaded report."
        )
    else:
        run_id = f"run-{uuid.uuid4().hex[:8]}"
        thread_config = {"configurable": {"thread_id": run_id}}
        st.session_state.checkpointer = MemorySaver()
        st.session_state.active_thread_id = run_id
        st.session_state.active_config = config
        st.session_state.paused_for_review = False

        try:
            graph = build_triage_graph(config, checkpointer=st.session_state.checkpointer)
            initial_state = {
                "run_id": run_id,
                "scenario_key": active_scenario_key,
                "scenario_title": scenario_title,
                "report": report_text.strip(),
                "timings": [],
                "fallback_stages": [],
                "revision_count": 0,
            }
            with st.spinner("Running multi-agent triage pipeline"):
                graph.invoke(initial_state, config=thread_config)
                snapshot = graph.get_state(thread_config)
                st.session_state.active_state = dict(snapshot.values)
                paused = "human_gate" in (snapshot.next or ())
                st.session_state.paused_for_review = paused
                if not paused:
                    _persist_run(
                        config.audit_db_path,
                        st.session_state.active_state,
                        config.provider.value,
                        config.model,
                    )
            st.rerun()
        except Exception as exc:
            st.error(f"Triage run failed: {exc}")


# ── Empty state ──────────────────────────────────────────────────────────────
state = st.session_state.active_state
if state is None:
    st.markdown(
        """
<div class="s-empty">
  <h2>Select a scenario and run triage</h2>
  <p>Three analysts run in parallel across telemetry, threat intelligence, and service impact. Findings flow through severity scoring, three containment options, an adversarial debate review, and a policy governance gate before producing the commander brief.</p>
</div>
""",
        unsafe_allow_html=True,
    )
    records = list_audit_records(config.audit_db_path, limit=5)
    if records:
        st.markdown('<div style="height:24px;"></div>', unsafe_allow_html=True)
        st.markdown('<div class="s-panel-title" style="margin-bottom:12px;">Recent runs</div>', unsafe_allow_html=True)
        for rec in records:
            c_sev = _sev_color(rec.severity)
            st.markdown(
                f"""
<div class="s-card" style="padding:14px 20px;">
  <div class="s-card-head" style="margin-bottom:0;">
    <span class="s-card-title">{_esc(rec.scenario_title)}</span>
    <span class="s-mono-meta" style="display:flex;align-items:center;gap:12px;">
      <span style="display:inline-flex;align-items:center;gap:6px;"><span class="s-dot" style="background:{c_sev};"></span>{_esc(rec.severity)}</span>
      <span>{_esc(rec.human_decision)}</span>
      <span>{rec.total_duration_ms} ms</span>
    </span>
  </div>
</div>
""",
                unsafe_allow_html=True,
            )
    st.stop()


# ── Top KPI strip ────────────────────────────────────────────────────────────
sev = state.get("severity_output", {})
gov = state.get("governance_output", {})
timings = state.get("timings", [])
total_ms = sum(int(t.get("duration_ms", 0)) for t in timings)
sev_label = str(sev.get("severity", "UNKNOWN"))
sev_conf = int(sev.get("confidence", 0))
verdict = str(gov.get("verdict", "UNKNOWN"))
verdict_display = "Review required" if verdict == "REQUIRES_HUMAN_REVIEW" else "Approved"
decision_display = str(state.get("human_decision", "Pending"))

st.markdown(
    f"""
<div class="s-kpi-grid">
  <div class="s-kpi">
    <div class="s-kpi-label">Severity</div>
    <div class="s-kpi-value"><span class="s-dot" style="background:{_sev_color(sev_label)};"></span>{_esc(sev_label)}</div>
    <div class="s-kpi-meta">{sev_conf}% confidence</div>
  </div>
  <div class="s-kpi">
    <div class="s-kpi-label">Governance</div>
    <div class="s-kpi-value"><span class="s-dot" style="background:{_verdict_color(verdict)};"></span>{_esc(verdict_display)}</div>
    <div class="s-kpi-meta">Privacy: {_esc(gov.get('data_privacy_risk', 'Medium'))}</div>
  </div>
  <div class="s-kpi">
    <div class="s-kpi-label">Decision</div>
    <div class="s-kpi-value">{_esc(decision_display)}</div>
    <div class="s-kpi-meta">Run {_esc(state.get('run_id', ''))}</div>
  </div>
  <div class="s-kpi">
    <div class="s-kpi-label">Pipeline latency</div>
    <div class="s-kpi-value">{total_ms} ms</div>
    <div class="s-kpi-meta">{len(timings)} stage(s) recorded</div>
  </div>
</div>
""",
    unsafe_allow_html=True,
)


# ── Human-in-the-loop Governance Gate ────────────────────────────────────────
if st.session_state.paused_for_review:
    policy_items = "".join(f"<li>{_esc(p)}</li>" for p in gov.get("policy_checks", []))
    st.markdown(
        f"""
<div class="s-gate">
  <div class="s-card-head">
    <span class="s-card-title" style="display:flex;align-items:center;gap:8px;">
      <span class="s-dot" style="background:#d99b38;"></span>
      Governance gate paused for human review
    </span>
    <span class="s-mono-meta">Escalation risk: {_esc(gov.get('escalation_risk', 'Medium'))}</span>
  </div>
  <p class="s-body">{_esc(gov.get('reasoning', ''))}</p>
  <ul class="s-list">{policy_items}</ul>
</div>
""",
        unsafe_allow_html=True,
    )

    with st.form("human_review_form"):
        c1, c2 = st.columns([1, 2])
        with c1:
            decision_choice = st.radio(
                "Decision",
                options=["Approved", "Escalated", "Revise"],
                horizontal=False,
            )
        with c2:
            reviewer_notes = st.text_area(
                "Reviewer notes",
                placeholder="Optional rationale or revision instructions for the planner",
                height=100,
            )
        submit_review = st.form_submit_button("Submit decision and resume", type="primary")

    if submit_review:
        active_cfg = st.session_state.active_config or config
        thread_config = {"configurable": {"thread_id": st.session_state.active_thread_id}}
        graph = build_triage_graph(active_cfg, checkpointer=st.session_state.checkpointer)
        next_revision = int(state.get("revision_count", 0)) + (1 if decision_choice == "Revise" else 0)
        graph.update_state(
            thread_config,
            {
                "human_decision": decision_choice,
                "reviewer_notes": reviewer_notes.strip(),
                "revision_count": next_revision,
            },
            as_node="human_gate",
        )
        with st.spinner("Resuming workflow"):
            graph.invoke(None, config=thread_config)
            snapshot = graph.get_state(thread_config)
            st.session_state.active_state = dict(snapshot.values)
            paused = "human_gate" in (snapshot.next or ())
            st.session_state.paused_for_review = paused
            if not paused:
                _persist_run(
                    active_cfg.audit_db_path,
                    st.session_state.active_state,
                    active_cfg.provider.value,
                    active_cfg.model,
                )
        st.rerun()


# ── Pipeline latency chart (one calm data moment) ────────────────────────────
if timings:
    max_ms = max(int(t.get("duration_ms", 1)) for t in timings) or 1
    rows_html = []
    for t in timings:
        stage_key = t.get("stage", "")
        ms = int(t.get("duration_ms", 0))
        status = t.get("status", "ok")
        dot_color = {"ok": "#4cc38a", "paused": "#d99b38", "fallback": "#e5484d"}.get(status, "#85858b")
        bar_color = "#d99b38" if status == "paused" else ("#e5484d" if status == "fallback" else "#60a5fa")
        pct = max(4, int((ms / max_ms) * 100))
        rows_html.append(
            f"""
<div class="s-stage-row">
  <div class="s-stage-name"><span class="s-dot" style="background:{dot_color};"></span>{_esc(STAGE_LABELS.get(stage_key, stage_key))}</div>
  <div class="s-bar-track"><div class="s-bar-fill" style="width:{pct}%;background:{bar_color};"></div></div>
  <div class="s-stage-ms">{ms} ms</div>
</div>"""
        )
    st.markdown(
        f"""
<div class="s-panel">
  <div class="s-panel-title">Execution timeline</div>
  <div class="s-panel-caption">Per-stage latency recorded across the LangGraph state machine</div>
  {"".join(rows_html)}
</div>
""",
        unsafe_allow_html=True,
    )

fallbacks = state.get("fallback_stages", [])
if fallbacks:
    st.caption(f"Structured JSON fallback triggered on: {', '.join(fallbacks)}")


# ── Detailed tabs ────────────────────────────────────────────────────────────
tab_brief, tab_plan, tab_specialists, tab_audit = st.tabs(
    ["Brief", "Plan and debate", "Specialists", "Audit log"]
)

with tab_brief:
    brief = state.get("commander_brief", {})
    if brief:
        residual_li = "".join(f"<li>{_esc(r)}</li>" for r in brief.get("residual_risks", []))
        decisions_li = "".join(f"<li>{_esc(d)}</li>" for d in brief.get("required_human_decisions", []))
        st.markdown(
            f"""
<div class="s-card">
  <div class="s-card-head">
    <span class="s-card-title">Commander brief</span>
    <span class="s-mono-meta">{_esc(brief.get('severity', sev_label))} · {int(brief.get('confidence', sev_conf))}% confidence</span>
  </div>
  <p class="s-body" style="margin-bottom:14px;">{_esc(brief.get('situation_summary', ''))}</p>
  <div class="s-divider"></div>
  <div class="s-card-title" style="margin-bottom:6px;">Recommended action</div>
  <p class="s-body">{_esc(brief.get('recommended_action', ''))}</p>
</div>
""",
            unsafe_allow_html=True,
        )
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown(
                f"""
<div class="s-card">
  <div class="s-card-title">Residual risks</div>
  <ul class="s-list">{residual_li}</ul>
</div>
""",
                unsafe_allow_html=True,
            )
        with col_b:
            st.markdown(
                f"""
<div class="s-card">
  <div class="s-card-title">Required human decisions</div>
  <ul class="s-list">{decisions_li}</ul>
</div>
""",
                unsafe_allow_html=True,
            )
        md_report = export_brief_markdown(state, state.get("scenario_title", "Incident"), state.get("run_id", "run"))
        st.download_button(
            "Export brief as Markdown",
            data=md_report,
            file_name=f"{state.get('run_id', 'incident')}-brief.md",
            mime="text/markdown",
        )
    else:
        st.markdown(
            """
<div class="s-card">
  <div class="s-card-title" style="margin-bottom:6px;">Brief pending</div>
  <p class="s-body">Complete the governance review above to resume the graph and generate the executive commander brief.</p>
</div>
""",
            unsafe_allow_html=True,
        )

with tab_plan:
    planner = state.get("planner_output", {})
    preferred = planner.get("preferred_coa_id", "")
    for coa in planner.get("courses_of_action", []):
        is_pref = coa.get("id") == preferred
        tag = "Recommended · " if is_pref else ""
        benefits_li = "".join(f"<li>{_esc(b)}</li>" for b in coa.get("benefits", []))
        risks_li = "".join(f"<li>{_esc(r)}</li>" for r in coa.get("risks", []))
        border = "rgba(96,165,250,0.45)" if is_pref else "rgba(237,237,237,0.08)"
        st.markdown(
            f"""
<div class="s-card" style="border-color:{border};">
  <div class="s-card-head">
    <span class="s-card-title">{_esc(coa.get('id', 'COA'))} · {_esc(coa.get('title', ''))}</span>
    <span class="s-mono-meta">{tag}Disruption: {_esc(coa.get('estimated_disruption', 'Medium'))}</span>
  </div>
  <p class="s-body">{_esc(coa.get('objective', ''))}</p>
  <div class="s-divider"></div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;">
    <div>
      <div class="s-kpi-label" style="margin-bottom:4px;">Benefits</div>
      <ul class="s-list">{benefits_li}</ul>
    </div>
    <div>
      <div class="s-kpi-label" style="margin-bottom:4px;">Risks</div>
      <ul class="s-list">{risks_li}</ul>
    </div>
  </div>
</div>
""",
            unsafe_allow_html=True,
        )

    debate = state.get("debate_output", {})
    if debate:
        ag = "".join(f"<li>{_esc(x)}</li>" for x in debate.get("agreements", []))
        di = "".join(f"<li>{_esc(x)}</li>" for x in debate.get("disagreements", []))
        mi = "".join(f"<li>{_esc(x)}</li>" for x in debate.get("missing_evidence", []))
        st.markdown(
            f"""
<div class="s-card">
  <div class="s-card-title" style="margin-bottom:8px;">Adversarial debate review</div>
  <p class="s-body" style="margin-bottom:12px;">{_esc(debate.get('revised_conclusion', ''))}</p>
  <div class="s-divider"></div>
  <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;">
    <div><div class="s-kpi-label">Agreements</div><ul class="s-list">{ag}</ul></div>
    <div><div class="s-kpi-label">Disagreements</div><ul class="s-list">{di}</ul></div>
    <div><div class="s-kpi-label">Missing evidence</div><ul class="s-list">{mi}</ul></div>
  </div>
</div>
""",
            unsafe_allow_html=True,
        )

with tab_specialists:
    cols = st.columns(3)
    for col, key in zip(cols, ["telemetry_output", "threat_intel_output", "impact_output"]):
        out = state.get(key, {})
        if not out:
            continue
        findings_li = "".join(f"<li>{_esc(f)}</li>" for f in out.get("findings", []))
        concerns_li = "".join(f"<li>{_esc(c)}</li>" for c in out.get("concerns", []))
        with col:
            st.markdown(
                f"""
<div class="s-card" style="height:100%;">
  <div class="s-card-head">
    <span class="s-card-title">{_esc(out.get('agent_name', key))}</span>
    <span class="s-mono-meta">{int(out.get('confidence', 0))}%</span>
  </div>
  <div class="s-kpi-label" style="margin-bottom:4px;">Findings</div>
  <ul class="s-list">{findings_li}</ul>
  <div class="s-divider"></div>
  <div class="s-kpi-label" style="margin-bottom:4px;">Concerns</div>
  <ul class="s-list">{concerns_li}</ul>
  <div class="s-divider"></div>
  <div class="s-kpi-label" style="margin-bottom:4px;">Recommendation</div>
  <p class="s-body">{_esc(out.get('recommendation', ''))}</p>
</div>
""",
                unsafe_allow_html=True,
            )

with tab_audit:
    db_path = (st.session_state.active_config or config).audit_db_path
    records = list_audit_records(db_path, limit=20)
    if not records:
        st.markdown('<p class="s-body">No completed runs recorded yet.</p>', unsafe_allow_html=True)
    else:
        for rec in records:
            c_sev = _sev_color(rec.severity)
            st.markdown(
                f"""
<div class="s-card" style="padding:16px 20px;">
  <div class="s-card-head" style="margin-bottom:6px;">
    <span class="s-card-title">{_esc(rec.scenario_title)}</span>
    <span class="s-mono-meta">{_esc(rec.provider)} / {_esc(rec.model)} · {rec.total_duration_ms} ms</span>
  </div>
  <div class="s-mono-meta" style="display:flex;gap:16px;align-items:center;">
    <span style="display:inline-flex;align-items:center;gap:6px;"><span class="s-dot" style="background:{c_sev};"></span>{_esc(rec.severity)}</span>
    <span>Verdict: {_esc(rec.governance_verdict)}</span>
    <span>Decision: {_esc(rec.human_decision)}</span>
    <span>{_esc(rec.created_at[:19].replace('T', ' '))} UTC</span>
  </div>
</div>
""",
                unsafe_allow_html=True,
            )
