# 🛡️ AI SOC Alert Investigation Agent

An autonomous AI Security Operations Center (SOC) agent that investigates cybersecurity alerts. It uses LangGraph for agent orchestration, OpenAI GPT-4o with tool-calling for dynamic multi-step reasoning, and Streamlit for an interactive analyst interface.

---

## 📑 Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Agentic Workflow & Architecture](#agentic-workflow--architecture)
- [Project Structure](#project-structure)
- [Investigation Tools](#investigation-tools)
- [Investigation Report Format](#investigation-report-format)
- [Safety & Guardrails](#safety--guardrails)
- [Installation & Setup](#installation--setup)
- [Running the Application](#running-the-application)
- [Testing](#testing)
- [Environment Variables](#environment-variables)
- [License](#license)

---

## 🎯 Overview

Traditional security chatbots merely answer questions with static text. The **AI SOC Alert Investigation Agent** is an autonomous agent that actively investigates alerts:
1. Receives an alert containing IoCs (IPs, domains, usernames, commands, etc.).
2. Autonomously inspects and reasons about the alert using an LLM.
3. Dynamically selects and invokes specialized investigation tools via OpenAI function-calling.
4. Observes tool results and feeds evidence back into the reasoning loop.
5. Recursively decides whether further tools are needed or whether sufficient evidence exists.
6. Halts at safe stopping conditions or completion.
7. Produces an enterprise-grade, structured 9-section investigation report.

---

## ✨ Key Features

- **Dynamic Tool Calling**: Tools are invoked through LLM-driven decision making, not hardcoded sequences.
- **Stateful Multi-Turn Loop**: LangGraph `StateGraph` models reasoning, tool execution, observation, and stopping logic.
- **Read-Only Safety**: Strictly passive investigation. No destructive actions (blocking IPs, modifying accounts, deleting files).
- **Simulated & Extensible Threat Intelligence**: Includes realistic local databases for IP reputation, WHOIS/DNS domain lookups, security log parsing, and MITRE ATT&CK correlation. Can be easily swapped for live APIs (VirusTotal, AbuseIPDB, Shodan, Splunk).
- **Enterprise Report Schema**: Validated with Pydantic V2 models, exportable to JSON.
- **Rich Streamlit UI**: Real-time execution trace, expandable tool inspection cards, risk score visualizers, sample alert templates, and report export.

---

## 🏗️ Agentic Workflow & Architecture

```
                    ┌────────────────────────┐
                    │      User Alert        │
                    │   (Streamlit Web UI)   │
                    └───────────┬────────────┘
                                │
                                ▼
                    ┌────────────────────────┐
                    │  Node: analyze_alert   │ ◄── Initial LLM reasoning
                    └───────────┬────────────┘
                                │
                                ▼
                    ┌────────────────────────┐
                    │  Node: execute_tools   │ ◄── Executes selected tools
                    └───────────┬────────────┘
                                │
                                ▼
                    ┌────────────────────────┐
         ┌───────── │Node: observe_and_reason│ ◄── Evaluates evidence collected
         │          └───────────┬────────────┘
         │                      │
[Loop if more tools             ▼
  needed & < max iter]  [Investigation Complete OR Max Iterations Reached]
         │                      │
         │                      ▼
         │          ┌────────────────────────┐
         └────────► │ Node: generate_report  │ ◄── Synthesizes structured JSON report
                    └───────────┬────────────┘
                                │
                                ▼
                    ┌────────────────────────┐
                    │  InvestigationReport   │ (Pydantic validated model)
                    └────────────────────────┘
```

---

## 📁 Project Structure

```
ai-soc-agent/
├── agent/
│   ├── __init__.py
│   ├── graph.py               # LangGraph StateGraph & conditional routing
│   ├── nodes.py               # Graph node handlers & tool schemas
│   ├── prompts.py             # System prompts & safety rules
│   └── state.py               # AgentState TypedDict schema
├── models/
│   ├── __init__.py
│   └── report.py              # Pydantic models for structured report (9 sections)
├── tools/
│   ├── __init__.py
│   ├── domain_investigation.py # Domain & WHOIS investigation tool
│   ├── ip_reputation.py       # IP reputation & threat intelligence lookup
│   ├── log_analysis.py        # Security log analysis & anomaly detection
│   └── security_evidence.py   # Cross-correlation & MITRE ATT&CK mapping
├── ui/
│   ├── __init__.py
│   └── app.py                 # Streamlit dashboard & analyst interface
├── tests/
│   ├── __init__.py
│   ├── smoke_test_stage1.py   # Models smoke test
│   ├── smoke_test_tools.py    # Tools smoke test
│   ├── smoke_test_agent.py    # Agent & routing smoke test
│   ├── test_agent.py          # Pytest suite for agent & prompts
│   └── test_tools.py          # Pytest suite for all 4 investigation tools
├── .env.example               # Environment variables template
├── .gitignore                 # Secrets & virtualenv exclusions
├── config.py                  # Central configuration loader
├── requirements.txt           # Project dependencies
└── README.md                  # Complete documentation
```

---

## 🛠️ Investigation Tools

| Tool | Function Name | Purpose |
|---|---|---|
| **Log Analysis** | `analyze_logs` | Analyzes simulated authentication logs, command execution, and proxy logs for brute-force attacks, off-hours access, lateral movement, and suspicious shell commands. |
| **IP Reputation** | `lookup_ip_reputation` | Evaluates IP abuse scores, Tor exit node status, open proxies, geolocation, ASN data, and association with known botnet/attack campaigns. |
| **Domain Investigation** | `investigate_domain` | Inspects domain age, registrant privacy, DNS records, SSL cert data, phishing indicators, and blocklist presence (PhishTank, Spamhaus, URLhaus). |
| **Security Evidence** | `analyze_security_evidence` | Cross-correlates findings from all tools, maps them to MITRE ATT&CK tactics/techniques, identifies evidence gaps, and computes an aggregate risk score. |

---

## 📋 Investigation Report Format

Every investigation produces a structured `InvestigationReport` covering 9 essential sections:

1. **Alert Summary**: Executive overview of the alert and findings.
2. **Alert Details**: Parsed target/source IPs, domain names, target accounts, and extracted IoCs.
3. **Evidence Collected**: Every piece of gathered data tagged with provenance (`SIMULATED_DATA`, `REAL_DATA`, or `LLM_INFERENCE`).
4. **Investigation Steps**: Chronological audit trail of reasoning steps, tool calls, and decisions.
5. **Findings**: Specific confirmed vs. suspected findings with assigned severity.
6. **Risk Assessment**: Calculated risk score (0–100), overall risk tier (MINIMAL to CRITICAL), attack vector, and potential impact.
7. **Confidence & Limitations**: Analyst confidence rating, data limitations, and underlying assumptions.
8. **Recommended Actions**: Prioritized remediation steps (IMMEDIATE, SHORT_TERM, LONG_TERM) and assigned teams.
9. **Final Analyst Summary**: Concluding narrative synthesis and sign-off.

---

## 🔒 Safety & Guardrails

- **Strictly Read-Only**: The agent only reads and queries data. It is programmatically and prompt-constrained against executing destructive operations (e.g. blocking firewall ports, terminating instances, deleting accounts).
- **Data Provenance Tagging**: All tool results and evidence records are explicitly labeled with their source tag.
- **Iteration Limits**: A hard safety guard (`MAX_ITERATIONS`, default 10) prevents infinite reasoning loops.
- **Factual Grounding**: The system prompt strictly prohibits inventing threat intelligence or hallucinating IoC reputations.
- **Resilient Error Handling**: Tools catch errors and return structured error payloads rather than raising unhandled exceptions.

---

## 🚀 Installation & Setup

### Prerequisites
- Python 3.10, 3.11, or 3.12
- Git
- OpenAI API Key (with access to `gpt-4o` or `gpt-4o-mini`)

### 1. Clone & Enter Repository
```bash
git clone <repo-url>
cd ai-soc-agent
```

### 2. Create and Activate Virtual Environment
On Windows (PowerShell):
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

On Linux / macOS:
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env     # On Linux/macOS
copy .env.example .env   # On Windows Command Prompt
Copy-Item .env.example .env  # On Windows PowerShell
```

Edit `.env` and provide your OpenAI API key:
```ini
OPENAI_API_KEY=sk-your-actual-api-key-here
OPENAI_MODEL=gpt-4o
MAX_ITERATIONS=10
LLM_TEMPERATURE=0
LOG_LEVEL=INFO
```
*(Alternatively, you can provide your API key directly via the Streamlit web sidebar at runtime).*

---

## 🖥️ Running the Application

### Option A: Streamlit Web Dashboard
Launch the web interface:
```bash
streamlit run ui/app.py
```
Open your browser at `http://localhost:8501`.

#### Using the Interface:
1. **Enter API Key**: Provide your OpenAI API key in the sidebar (if not already set in `.env`).
2. **Choose or Enter an Alert**:
   - Click one of the quick sample alerts in the sidebar (e.g., *SSH Brute Force*, *Phishing Click*, *Suspicious Outbound*).
   - Or paste custom security alert text into the input field and select its severity.
3. **Start Investigation**: Click **🚀 Start Investigation**.
4. **Inspect Findings**:
   - **🧠 Agent Execution Trace**: Review step-by-step reasoning and tool invocation events.
   - **🔧 Tool Results**: Inspect raw output and structured findings from individual tools.
   - **📋 Investigation Report**: View the 9-section report, risk score card, recommended actions, and export the report to JSON.

### Option B: Terminal CLI Runner
You can also run investigations directly from your terminal with live trace streaming:
```bash
# Run with default SSH brute-force sample alert
python run_investigation_cli.py

# Run with a custom alert and severity
python run_investigation_cli.py --alert "Suspicious outbound curl from 10.0.0.5 to malicious-c2.ru" --severity CRITICAL

# Output pure JSON report
python run_investigation_cli.py --alert "Failed SSH logins from 185.220.101.45" --json
```

---

## 🧪 Testing

The test suite includes **68** comprehensive unit and integration tests covering the Pydantic models, all 4 tools, agent state schemas, prompt construction, multi-turn agentic loop reasoning, and LangGraph routing logic.

### Run All Pytest Tests:
```bash
pytest tests/ -v
```

### Run Standalone Smoke Tests:
```bash
# Stage 1: Pydantic report models validation
python tests/smoke_test_stage1.py

# Stage 2: Tool execution and edge cases
python tests/smoke_test_tools.py

# Stage 3: Agent structure, dispatch & routing
python tests/smoke_test_agent.py
```

All smoke tests run 100% locally with zero external network calls or API credits required.

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|---|---|---|
| `OPENAI_API_KEY` | *(None)* | OpenAI API key for LLM reasoning and tool calling. |
| `OPENAI_MODEL` | `gpt-4o` | LLM model to use (supports `gpt-4o`, `gpt-4o-mini`, `gpt-4-turbo`). |
| `MAX_ITERATIONS` | `10` | Maximum number of tool execution cycles before forcing report synthesis. |
| `LLM_TEMPERATURE` | `0` | Temperature for deterministic reasoning. |
| `LOG_LEVEL` | `INFO` | Console logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

---

## 📄 License
MIT License. Built for security analysts and SOC teams.
