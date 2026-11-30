# 🛡️ AI SOC Alert Investigation Agent
### Autonomous Cybersecurity Alert Investigation Agent (Xiarch Bharat Assessment Implementation)

An enterprise-grade autonomous Security Operations Center (SOC) agent that ingests cybersecurity alerts, formulates high-level natural-language investigation goals, dynamically decomposes them into measurable milestones, reasons through multi-turn tool calling loops, autonomously detects and recovers from tool disruptions, and synthesizes 10-section structured incident reports exportable to both JSON and Markdown.

Built with **Python 3.12**, **LangGraph** (`StateGraph`), **OpenAI API** (`gpt-4o` function calling), **Pydantic V2**, and **Streamlit**.

---

## 📑 Table of Contents

- [Assessment Requirements Compliance Matrix](#-assessment-requirements-compliance-matrix)
- [System Overview & Architecture](#-system-overview--architecture)
- [Key Autonomous Capabilities](#-key-autonomous-capabilities)
  - [1. Autonomous Goal Formulation & Milestone Decomposition](#1-autonomous-goal-formulation--milestone-decomposition)
  - [2. Dynamic Tool Calling & ReAct Orchestration](#2-dynamic-tool-calling--react-orchestration)
  - [3. Failure Simulation & Autonomous Recovery Engine](#3-failure-simulation--autonomous-recovery-engine)
  - [4. Structured 10-Section Investigation Report](#4-structured-10-section-investigation-report)
- [Forensic Tool Suite (Read-Only)](#-forensic-tool-suite-read-only)
- [Project Directory Structure](#-project-directory-structure)
- [Installation & Setup](#-installation--setup)
- [Execution & Usage Guide](#-execution--usage-guide)
  - [Mode A: Streamlit Interactive Web Interface](#mode-a-streamlit-interactive-web-interface)
  - [Mode B: Terminal CLI Runner](#mode-b-terminal-cli-runner)
  - [Mode C: Multi-Scenario Walkthrough Runner](#mode-c-multi-scenario-walkthrough-runner)
- [Test Suite (93 Passing Tests)](#-test-suite-93-passing-tests)
- [Deliverables & Documentation Index](#-deliverables--documentation-index)
- [Safety & Ethics Policy](#-safety--ethics-policy)

---

## 🏆 Assessment Requirements Compliance Matrix

| Xiarch Assessment Requirement | Implementation Component | Status | Verification Reference |
| :--- | :--- | :---: | :--- |
| **Autonomous Goal Formulation & Decomposition** | `agent/nodes.py` (`plan_investigation`), `agent/prompts.py`, `ui/app.py` | ✅ **Complete** | Formulates primary hypothesis, extracts IoCs, tracks sub-goals (`SG-1`..`SG-3`) with status |
| **Dynamic LLM Tool Selection & Reasoning Loop** | `agent/graph.py`, `agent/nodes.py` (`observe_and_reason`) | ✅ **Complete** | Genuine multi-turn LangGraph ReAct loop via OpenAI tool calling; no hardcoded tool paths |
| **Read-Only Forensic Safety Boundaries** | `tools/`, `agent/prompts.py` | ✅ **Complete** | Read-only telemetry analysis; no destructive blocking or system modification actions |
| **Tool Failure Simulation Mode** | `agent/nodes.py` (`execute_tools`), `ui/app.py`, CLI | ✅ **Complete** | Injects `TIMEOUT`, `RATE_LIMIT`, `SERVICE_UNAVAILABLE` with trigger limits |
| **Autonomous Recovery & Tool Pivoting** | `agent/nodes.py` (`observe_and_reason`), `agent/prompts.py` | ✅ **Complete** | Agent observes tool failure, reasons, and dynamically pivots to alternative tools (`ALTERNATIVE_TOOL_SELECTED`) |
| **Visible Trace in UI & CLI** | `ui/app.py`, `run_investigation_cli.py`, `demo_investigation.py` | ✅ **Complete** | Step-by-step trace showing `PLANNING`, `TOOL_FAILURE` (⚠️), `FAILURE_RECOVERY` (🛡️), and audit container |
| **Structured 10-Section Report with Export** | `models/report.py` (`InvestigationReport`), `ui/app.py` | ✅ **Complete** | Full 10-section report including Goal Decomposition & Failure Audits; JSON & Markdown download |
| **Architecture Diagram (Mermaid)** | `docs/architecture_diagram.md` | ✅ **Complete** | State machine, sequence diagrams, and rendering guides |
| **Three Real-World Run Transcripts** | `transcripts/` | ✅ **Complete** | Transcripts for SSH Brute Force, Phishing, and Tool Failure Simulation & Recovery |
| **1-Page Design Write-Up** | `DESIGN_WRITEUP.md` | ✅ **Complete** | Concise 1-page write-up covering architecture, decomposition, orchestration, and trade-offs |
| **Rigorous Automated Test Suite** | `tests/` | ✅ **Complete** | **93 passing unit & integration tests** across 5 test suites |

---

## 🏗️ System Overview & Architecture

The agent is organized as a compiled **LangGraph `StateGraph`** with deterministic conditional routing:

```
                    ┌──────────────────────────────────────────────┐
                    │               Incoming Alert                 │
                    │   (Streamlit Web UI / CLI / Demo Runner)     │
                    └──────────────────────┬───────────────────────┘
                                           │
                                           ▼
                    ┌──────────────────────────────────────────────┐
                    │          Node: plan_investigation            │ ◄── Goal Decomposition into
                    └──────────────────────┬───────────────────────┘     Hypothesis & Milestones
                                           │
                                           ▼
                    ┌──────────────────────────────────────────────┐
                    │             Node: analyze_alert              │ ◄── Initial LLM Tool Selection
                    └──────────────────────┬───────────────────────┘
                                           │
                                           ▼
                    ┌──────────────────────────────────────────────┐
                    │             Node: execute_tools              │ ◄── Safety & Failure Simulation
                    └──────────────────────┬───────────────────────┘     Interceptor
                                           │
                                           ▼
                    ┌──────────────────────────────────────────────┐
         ┌───────── │          Node: observe_and_reason            │ ◄── Evidence Evaluation, Dynamic
         │          └──────────────────────┬───────────────────────┘     Tool Pivoting & Recovery
         │                                 │
[Loop if should_continue                   ▼
  AND iter < MAX_ITERATIONS]     [Investigation Complete OR
         │                         Max Iterations Reached]
         │                                 │
         │                                 ▼
         │          ┌──────────────────────────────────────────────┐
         └────────► │            Node: generate_report             │ ◄── 10-Section Synthesis
                    └──────────────────────┬───────────────────────┘     (JSON & Markdown Export)
                                           │
                                           ▼
                    ┌──────────────────────────────────────────────┐
                    │       InvestigationReport (Pydantic V2)      │
                    └──────────────────────────────────────────────┘
```

> **Full Diagram Details:** See [docs/architecture_diagram.md](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/docs/architecture_diagram.md) for full Mermaid state machine and sequence flows.

---

## 🚀 Key Autonomous Capabilities

### 1. Autonomous Goal Formulation & Milestone Decomposition
Unlike standard chatbots that react blindly, the agent first parses the alert and natural-language goal into a structured **Investigation Plan**:
- **Primary Hypothesis Formulation:** Synthesizes initial threat actor intent (e.g. brute force vs. spearphishing).
- **Sub-Goals & Milestones (`SG-1`, `SG-2`, `SG-3`):** Breaks the investigation into granular objectives mapped to specific target tools.
- **Dynamic Status Tracking:** Sub-goals update from `PENDING` to `COMPLETED` as evidence accumulates.

### 2. Dynamic Tool Calling & ReAct Orchestration
- Driven by genuine LLM function calling (`bind_tools`) with zero hardcoded sequences.
- Tools return structured findings and telemetry that the LLM analyzes in subsequent turns.
- Halts autonomously once sufficient evidence is gathered or at safety boundaries (`MAX_ITERATIONS`).

### 3. Failure Simulation & Autonomous Recovery Engine
- **Failure Modes Supported:** `TIMEOUT` (connection latency), `RATE_LIMIT` (HTTP 429), `SERVICE_UNAVAILABLE` (HTTP 503), `INVALID_RESPONSE` (malformed data).
- **Interceptor:** Intercepts targeted tool calls based on `simulation_config` and injects controlled exceptions.
- **Recovery Strategy Classification:**
  1. `ALTERNATIVE_TOOL_SELECTED`: Agent detects tool outage and dynamically pivots to alternative data sources (e.g. pivoting from external IP reputation to internal host authentication telemetry).
  2. `RETRY`: Agent retries transient requests once conditions clear.
  3. `GRACEFUL_DEGRADATION`: Agent proceeds with partial data and documents limitations.
- **Audit Log:** Recorded in execution traces and embedded into Section 0.5 of the incident report.

### 4. Structured 10-Section Investigation Report
Validated by Pydantic V2 models, exportable as both `.json` and `.md`:
1. **Section 0:** Autonomous Goal Formulation & Plan (Hypothesis, IoCs, Milestones)
2. **Section 0.5:** Tool Failure Simulation & Autonomous Recovery Audit (if disruptions occurred)
3. **Section 1:** Executive Alert Summary
4. **Section 2:** Parsed Alert Details (IPs, domains, accounts, IoCs)
5. **Section 3:** Evidence Collected (with provenance tags `SIMULATED_DATA` / `REAL_DATA`)
6. **Section 4:** Chronological Investigation Steps Trace
7. **Section 5:** Confirmed vs. Suspected Findings
8. **Section 6:** Risk Assessment (Risk Score 0–100, Risk Level, Attack Vector, Impact)
9. **Section 7:** Confidence & Limitations (Gaps, assumptions, recommended data)
10. **Section 8:** Prioritized Recommended Actions (`IMMEDIATE`, `SHORT_TERM`, `LONG_TERM`)
11. **Section 9:** Final Analyst Closing Narrative

---

## 🛠️ Forensic Tool Suite (Read-Only)

All tools are strictly passive and non-destructive:

| Tool Name | Module | Capabilities & Telemetry |
| :--- | :--- | :--- |
| `lookup_ip_reputation` | `tools/ip_reputation.py` | Abuse scores, Tor exit node status, threat categories, ASN, geolocation, botnet campaigns. |
| `analyze_logs` | `tools/log_analysis.py` | Authentication logs, brute-force counts, off-hours access, lateral movement, shell execution history. |
| `investigate_domain` | `tools/domain_investigation.py` | WHOIS domain age, registrant privacy, brand impersonation, deceptive TLDs, blocklist hits. |
| `analyze_security_evidence`| `tools/security_evidence.py` | Multi-source correlation, MITRE ATT&CK technique mapping, attack chain graph, risk score calculation. |

---

## 📁 Project Directory Structure

```text
ai-soc-agent/
├── agent/
│   ├── graph.py                   # LangGraph StateGraph & conditional routing
│   ├── nodes.py                   # Graph node logic & failure interceptor
│   ├── prompts.py                 # System prompts, goal planning & recovery rules
│   └── state.py                   # AgentState TypedDict schema
├── models/
│   └── report.py                  # Pydantic V2 schemas & export_markdown() method
├── tools/
│   ├── domain_investigation.py    # WHOIS and domain reputation tool
│   ├── ip_reputation.py           # IP reputation and Tor detection tool
│   ├── log_analysis.py            # Authentication & command telemetry tool
│   └── security_evidence.py       # Cross-correlation & MITRE ATT&CK mapping tool
├── ui/
│   └── app.py                     # Streamlit analyst dashboard & simulation controls
├── docs/
│   └── architecture_diagram.md    # Mermaid architecture diagrams & design flows
├── transcripts/
│   ├── run_1_ssh_brute_force.md   # Transcript: SSH brute force compromise
│   ├── run_2_phishing_credential_theft.md # Transcript: Phishing link click
│   └── run_3_failure_recovery.md  # Transcript: Simulated timeout & agent pivot
├── tests/
│   ├── test_agent.py              # Agent state & prompt tests
│   ├── test_agent_loop.py         # Multi-turn LangGraph loop tests
│   ├── test_failure_recovery.py   # Failure interceptor & recovery tests
│   ├── test_planning.py           # Goal decomposition & milestone tests
│   ├── test_report_export.py      # Markdown report export tests
│   └── test_tools.py              # Forensic tool unit tests
├── config.py                      # Central settings & env loader
├── demo_investigation.py          # Multi-scenario CLI demonstration runner
├── DESIGN_WRITEUP.md              # 1-Page system design write-up
├── README.md                      # Comprehensive project documentation
├── requirements.txt               # Python package dependencies
└── run_investigation_cli.py       # Terminal CLI runner
```

---

## 💻 Installation & Setup

### Prerequisites
- Python 3.10, 3.11, or 3.12
- Git
- OpenAI API Key (access to `gpt-4o` or `gpt-4o-mini`)

### 1. Clone & Enter Repository
```powershell
cd C:\Users\Admin\OneDrive\Desktop\KK\ai-soc-agent
```

### 2. Activate Virtual Environment
On Windows (PowerShell):
```powershell
.\venv\Scripts\Activate.ps1
```
On Linux / macOS:
```bash
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment
Create `.env` file (or copy from `.env.example`):
```ini
OPENAI_API_KEY=sk-your-openai-api-key-here
OPENAI_MODEL=gpt-4o
MAX_ITERATIONS=10
LLM_TEMPERATURE=0
LOG_LEVEL=INFO
```
*(Note: An API key can also be entered directly in the Streamlit web sidebar).*

---

## 🎮 Execution & Usage Guide

### Mode A: Streamlit Interactive Web Interface
Launch the analyst dashboard:
```powershell
streamlit run ui/app.py
```
Open your browser at `http://localhost:8501`.

**Features in UI:**
- **🎯 Autonomous Goal Formulation:** Enter a natural language goal or use quick scenario presets.
- **🛠️ Failure Simulation Controls:** Toggle `Simulate Tool Failure (Xiarch Test)`, pick tool to fail, and select failure type (`TIMEOUT`, `RATE_LIMIT`, `SERVICE_UNAVAILABLE`).
- **Interactive Visual Cards:** View Autonomous Plan, Milestone Badges, Real-Time Trace with Failure (⚠️) and Recovery (🛡️) tags.
- **Export Options:** Download full report as either **JSON** or **Markdown** (`.md`).

---

### Mode B: Terminal CLI Runner
Run autonomous investigations from the command line:

```powershell
# 1. Standard investigation with custom goal and alert
python run_investigation_cli.py `
  --alert "Multiple failed SSH attempts from 185.220.101.45 on host 10.0.0.5" `
  --goal "Determine if host 10.0.0.5 was breached and identify compromise scope" `
  --severity HIGH

# 2. Run with Tool Failure Simulation (Xiarch Assessment Mode)
python run_investigation_cli.py `
  --simulate-failure `
  --fail-tool lookup_ip_reputation `
  --failure-type TIMEOUT

# 3. Export pure Markdown report directly to terminal / file
python run_investigation_cli.py --markdown > soc_report.md
```

---

### Mode C: Multi-Scenario Walkthrough Runner
Reproduce real-world cybersecurity scenarios (with or without live API keys):

```powershell
# Scenario 1: SSH Brute Force with Tor Origin
python demo_investigation.py --scenario ssh_brute_force

# Scenario 2: Phishing Link Click & Credential Harvesting
python demo_investigation.py --scenario phishing

# Scenario 3: Tool Failure Simulation & Autonomous Agent Recovery
python demo_investigation.py `
  --scenario ssh_brute_force `
  --simulate-failure `
  --fail-tool lookup_ip_reputation `
  --failure-type TIMEOUT `
  --markdown
```

---

## 🧪 Test Suite (93 Passing Tests)

The repository includes a comprehensive, automated test suite covering all modules:

```powershell
# Windows (PowerShell with venv)
.\venv\Scripts\python.exe -m pytest tests/ -v

# Linux / macOS
python -m pytest tests/ -v
```

### Test Breakdown
- `tests/test_planning.py`: Goal decomposition, milestone schemas, fallback plan synthesis.
- `tests/test_failure_recovery.py`: Interceptor simulation, trigger limit, tool pivot tracking, full graph recovery.
- `tests/test_report_export.py`: 10-section Markdown report generation, milestone tables, failure badges.
- `tests/test_agent_loop.py`: Multi-turn LangGraph ReAct loop, stopping logic, LLM error handling.
- `tests/test_agent.py`: Agent state schemas, system prompts, routing logic.
- `tests/test_tools.py`: Unit tests for log analysis, IP reputation, domain investigation, and MITRE correlation.

**Latest Test Run Result:** `93 passed in 5.62s` (100% passing). Zero warnings — `pytest.ini` configures `asyncio_mode = strict`.

---

## 📑 Deliverables & Documentation Index

| Deliverable | Location | Description |
| :--- | :--- | :--- |
| **Architecture Diagram** | [`docs/architecture_diagram.md`](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/docs/architecture_diagram.md) | Mermaid State Machine & Sequence Diagrams |
| **System Design Write-Up** | [`DESIGN_WRITEUP.md`](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/DESIGN_WRITEUP.md) | Strict 1-Page Engineering Design Document |
| **Run Transcript 1** | [`transcripts/run_1_ssh_brute_force.md`](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/transcripts/run_1_ssh_brute_force.md) | SSH Brute Force Intrusion Run Transcript |
| **Run Transcript 2** | [`transcripts/run_2_phishing_credential_theft.md`](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/transcripts/run_2_phishing_credential_theft.md) | Phishing Credential Theft Run Transcript |
| **Run Transcript 3** | [`transcripts/run_3_failure_recovery.md`](file:///C:/Users/Admin/OneDrive/Desktop/KK/ai-soc-agent/transcripts/run_3_failure_recovery.md) | Tool Disruption & Autonomous Pivot Transcript |

---

## 🔒 Safety & Ethics Policy

- **Strictly Passive**: This agent is intentionally architected as a read-only forensic investigator.
- **Safe Guardrails**: Hard iteration caps (`MAX_ITERATIONS`) and deterministic state machine boundaries prevent unconstrained execution loops.
- **Human-in-the-Loop Remediation**: Containment and remediation actions are prioritized and assigned to human operational teams for final review and approval.
