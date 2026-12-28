# Sentinel — Multi-Agent SOC Incident Triage Copilot

Sentinel orchestrates eight specialized security agents via **LangGraph** to transform raw incident telemetry into validated severity assessments, ranked containment options, an adversarial review, a policy compliance gate with **checkpointed human-in-the-loop pause/resume**, and an executive brief.

## Architecture

```mermaid
flowchart LR
  Input[Incident Report] --> P[Parallel Triage<br/>Telemetry + Threat Intel + Impact]
  P --> S[Severity Triage]
  S --> Pl[Containment Planner]
  Pl --> D[Adversarial Debate]
  D --> G[Governance Gate]
  G -- APPROVED --> C[Commander Brief]
  G -- REQUIRES_HUMAN_REVIEW --> H[Human Gate Pause]
  H -- Revise --> Pl
  H -- Approve / Escalate --> C
```

## Key Engineering Highlights

- **Parallel Fan-Out Execution:** Telemetry, Threat Intelligence, and Service Impact analysts execute concurrently via `ThreadPoolExecutor` inside a LangGraph `StateGraph`.
- **Validated Structured Outputs:** Every agent conforms to strict **Pydantic v2** JSON schemas with extraction, single-retry recovery, and deterministic fallbacks.
- **Real Human-in-the-Loop Governance:** Uses LangGraph checkpointing (`interrupt_before=["human_gate"]`) so high-risk plans genuinely pause for operator approval, escalation, or revision notes.
- **Multi-Provider LLM Layer:** Supports **Ollama** (`llama3:latest` locally) and cloud APIs (**Groq**, **Gemini**, **OpenRouter**), plus built-in **Demo mode** with cached scenarios so interactive previews run with zero keys.
- **Observability & Auditability:** Per-stage latency timeline, SQLite run history, custom log/report upload (`.txt`, `.json`, `.csv`, `.log`, `.md`), and Markdown brief export.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -v
streamlit run app.py
```

Copy `.env.example` to `.env` to configure a local Ollama server or free-tier API key (`GROQ_API_KEY`, `GOOGLE_API_KEY`, or `OPENROUTER_API_KEY`).

## Sample Incident Reports

Five synthetic reports are included under `sample_reports/` for end-to-end testing across phishing/OAuth abuse, CI supply-chain compromise, L7 DDoS, insider data export (JSON), and low-severity port scans.

## Deployment (Streamlit Community Cloud)

1. Set **Main file path** to `app.py`.
2. Optionally add `LLM_PROVIDER` and the corresponding API key under **App Settings → Secrets**. Without secrets, the app serves built-in cached demo scenarios cleanly.
