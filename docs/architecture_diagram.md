# AI SOC Alert Investigation Agent — Architecture & System Design

This document details the architectural design, workflow state machine, goal decomposition pipeline, failure simulation and autonomous recovery mechanics, and report synthesis engine of the **AI SOC Alert Investigation Agent**.

---

## 1. High-Level System Architecture

```mermaid
graph TD
    classDef client fill:#e1f5fe,stroke:#0288d1,stroke-width:2px;
    classDef core fill:#ede7f6,stroke:#512da8,stroke-width:2px;
    classDef tools fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
    classDef data fill:#fff3e0,stroke:#ef6c00,stroke-width:2px;
    classDef report fill:#fce4ec,stroke:#c2185b,stroke-width:2px;

    subgraph INGESTION ["1. Ingestion & Interface Layer"]
        CLI["CLI Runner<br/>(run_investigation_cli.py)"]:::client
        UI["Streamlit Web App<br/>(ui/app.py)"]:::client
        DEMO["Scenario Walkthrough<br/>(demo_investigation.py)"]:::client
    end

    subgraph ORCHESTRATION ["2. LangGraph Autonomous Agent Engine"]
        STATE["AgentState (TypedDict)<br/>Messages, Plan, IoCs, Steps, Failures"]:::core
        PLAN_NODE["plan_investigation<br/>(Hypothesis & Milestones)"]:::core
        ANALYZE_NODE["analyze_alert<br/>(Initial Tool Selection)"]:::core
        EXEC_NODE["execute_tools<br/>(Safety & Failure Interceptor)"]:::core
        REASON_NODE["observe_and_reason<br/>(Dynamic Tool Calling & Recovery)"]:::core
        REPORT_NODE["generate_report<br/>(10-Section Synthesis)"]:::core
    end

    subgraph TOOLS_LAYER ["3. Read-Only Forensic Tool Suite"]
        IP_TOOL["lookup_ip_reputation<br/>(Threat Intelligence)"]:::tools
        LOG_TOOL["analyze_logs<br/>(Auth & Command Telemetry)"]:::tools
        DOM_TOOL["investigate_domain<br/>(WHOIS & Age Reputation)"]:::tools
        SEC_TOOL["analyze_security_evidence<br/>(MITRE & Attack Correlation)"]:::tools
    end

    subgraph TELEMETRY ["4. Data & Threat Feeds"]
        TOR_DB[("Tor & Abuse Feed<br/>(Simulated Tor DB)")]:::data
        AUTH_LOGS[("Host Logs<br/>(Auth, Syslog, Web Proxy)")]:::data
        WHOIS_DB[("Domain Registry<br/>(WHOIS & Threat Feeds)")]:::data
    end

    subgraph OUTPUT ["5. Report & Audit Output"]
        JSON_OUT["Structured JSON Report<br/>(Pydantic Validation)"]:::report
        MD_OUT["Professional Markdown Report<br/>(Audit & Remediation)"]:::report
        AUDIT_LOG["Failure Simulation &<br/>Autonomous Recovery Audit"]:::report
    end

    %% Flow connections
    CLI -->|Goal + Alert| STATE
    UI -->|Goal + Alert + Sim Config| STATE
    DEMO -->|Scenario Preset| STATE

    STATE --> PLAN_NODE
    PLAN_NODE --> ANALYZE_NODE
    ANALYZE_NODE -->|Conditional Route| EXEC_NODE
    EXEC_NODE --> REASON_NODE
    REASON_NODE -->|Loop if should_continue| EXEC_NODE
    REASON_NODE -->|Route when complete| REPORT_NODE

    EXEC_NODE -.-> IP_TOOL
    EXEC_NODE -.-> LOG_TOOL
    EXEC_NODE -.-> DOM_TOOL
    EXEC_NODE -.-> SEC_TOOL

    IP_TOOL -.-> TOR_DB
    LOG_TOOL -.-> AUTH_LOGS
    DOM_TOOL -.-> WHOIS_DB

    REPORT_NODE --> JSON_OUT
    REPORT_NODE --> MD_OUT
    REPORT_NODE --> AUDIT_LOG
```

---

## 2. LangGraph State Machine Architecture

The core investigation agent is modeled as a compiled **LangGraph `StateGraph`** governed by deterministic conditional routing and LLM reasoning cycles.

```mermaid
stateDiagram-v2
    [*] --> plan_investigation: Ingest Alert & Natural-Language Goal

    state plan_investigation {
        [*] --> DecomposeGoal
        DecomposeGoal --> FormulateHypothesis
        FormulateHypothesis --> IdentifyIoCs
        IdentifyIoCs --> MapMilestones
        MapMilestones --> [*]
    }

    plan_investigation --> analyze_alert: Initial Plan Generated

    state analyze_alert {
        [*] --> BindTools
        BindTools --> EvaluateInitialIoCs
        EvaluateInitialIoCs --> SelectFirstTools
        SelectFirstTools --> [*]
    }

    analyze_alert --> execute_tools: Tool Calls Requested
    analyze_alert --> generate_report: No Tools Needed / Error

    state execute_tools {
        [*] --> CheckSimulationConfig
        CheckSimulationConfig --> InjectFailure: Matches Target Tool & Trigger Count
        CheckSimulationConfig --> DispatchReadOnlyTool: Normal Safe Execution
        InjectFailure --> RecordFailureEvent: Append PENDING_RECOVERY
        DispatchReadOnlyTool --> FormatEvidenceOutput
        RecordFailureEvent --> FormatEvidenceOutput
        FormatEvidenceOutput --> [*]
    }

    execute_tools --> observe_and_reason: Tool Outputs & Errors Ingested

    state observe_and_reason {
        [*] --> IngestToolObservations
        IngestToolObservations --> DetectPendingFailures
        DetectPendingFailures --> SelectRecoveryStrategy: Classify Pivot / Retry / Degrade
        SelectRecoveryStrategy --> FormulateNextHypothesis
        FormulateNextHypothesis --> EvaluateStoppingCondition
        EvaluateStoppingCondition --> [*]
    }

    observe_and_reason --> execute_tools: should_continue = True AND iter < MAX_ITERATIONS
    observe_and_reason --> generate_report: should_continue = False OR iter >= MAX_ITERATIONS

    state generate_report {
        [*] --> SynthesizeEvidence
        SynthesizeEvidence --> MapMITRETechniques
        MapMITRETechniques --> AssessRiskScore
        AssessRiskScore --> DocumentLimitationsAndRecoveries
        DocumentLimitationsAndRecoveries --> PrioritizeRemediationActions
        PrioritizeRemediationActions --> GenerateJSONAndMarkdown
        GenerateJSONAndMarkdown --> [*]
    }

    generate_report --> [*]: Completed AgentState
```

---

## 3. Autonomous Goal Formulation & Dynamic Decomposition

When an alert is received, the agent immediately analyzes the problem and decomposes the high-level intent into actionable sub-goals and milestones before invoking tools:

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst / Pipeline
    participant State as AgentState
    participant PlanNode as plan_investigation
    participant LLM as OpenAI (GPT-4o)

    Analyst->>State: Submit Alert + High-Level Goal
    State->>PlanNode: Ingest Initial State
    PlanNode->>LLM: Prompt with GOAL_PLANNING_PROMPT
    Note over PlanNode,LLM: Goal: "Determine root cause, account compromise, and blast radius"
    LLM-->>PlanNode: JSON Plan (Hypothesis, Key IoCs, Sub-Goals, Anticipated Tools)
    PlanNode->>State: Record PLANNING trace step
    PlanNode->>State: Store investigation_plan & milestones in AgentState
    State-->>Analyst: Visual Plan Card Rendered (Streamlit / CLI)
```

### Plan Decomposition Schema
```json
{
  "primary_hypothesis": "External source conducted SSH brute force and accessed internal host via compromised credentials.",
  "key_iocs": ["185.220.101.45", "10.0.0.5", "deploy"],
  "anticipated_tools": ["lookup_ip_reputation", "analyze_logs", "analyze_security_evidence"],
  "sub_goals": [
    {
      "id": "SG-1",
      "description": "Check IP reputation and Tor exit node threat feeds for 185.220.101.45",
      "target_tool": "lookup_ip_reputation",
      "status": "PENDING"
    },
    {
      "id": "SG-2",
      "description": "Audit authentication telemetry for password spray and shell execution",
      "target_tool": "analyze_logs",
      "status": "PENDING"
    },
    {
      "id": "SG-3",
      "description": "Correlate multi-source telemetry and map to MITRE ATT&CK framework",
      "target_tool": "analyze_security_evidence",
      "status": "PENDING"
    }
  ]
}
```

---

## 4. Failure Simulation & Autonomous Recovery Loop

The agent features a built-in **Failure Simulation & Autonomous Recovery Engine** designed for resilience against transient failures, timeouts, and rate limits:

```mermaid
sequenceDiagram
    autonumber
    participant Engine as LangGraph Engine
    participant Exec as execute_tools (Interceptor)
    participant Tool as Tool Dispatcher
    participant Reason as observe_and_reason
    participant LLM as OpenAI (GPT-4o)

    Engine->>Exec: Dispatch Tool Request (e.g., lookup_ip_reputation)
    alt Simulation Active for Target Tool
        Exec->>Exec: Intercept Call (trigger_count matched)
        Exec->>Engine: Raise SIMULATED_TEST_FAILURE: TIMEOUT after 10000ms
        Exec->>Engine: Append TOOL_FAILURE step to Execution Trace
        Exec->>Engine: Add failure record (recovery_status="PENDING_RECOVERY")
    else Normal Tool Execution
        Exec->>Tool: Execute Read-Only Tool
        Tool-->>Exec: Return Verified Telemetry
    end

    Exec->>Reason: Deliver Tool Results & Disruption Notice
    Reason->>Reason: Detect PENDING_RECOVERY failure record
    Reason->>LLM: Prompt with Failure Context & Re-Planning Request
    Note over Reason,LLM: "Tool lookup_ip_reputation failed with TIMEOUT. Adapt plan."
    LLM-->>Reason: Autonomous Re-Planning Response (Pivots to alternative tool: analyze_logs)
    
    Reason->>Reason: Classify Strategy: ALTERNATIVE_TOOL_SELECTED
    Reason->>Reason: Update failure record: recovery_status="RECOVERED"
    Reason->>Engine: Append FAILURE_RECOVERY step to Execution Trace
    Reason->>Engine: Route to execute_tools with alternative tool
```

### Recovery Strategies
1. **ALTERNATIVE_TOOL_SELECTED**: The agent detects a non-responsive tool and dynamically pivots to an alternative data source (e.g., pivoting from external IP threat feed to internal host log telemetry).
2. **RETRY**: For transient rate limits or connection blips, the agent re-executes the tool on the next turn when the transient condition clears.
3. **GRACEFUL_DEGRADATION**: If no alternative tool is available, the agent proceeds using partial evidence, explicitly documenting the limitation in Section 7 of the report.

---

## 5. Report Synthesis & Multi-Format Export Architecture

Once evidence collection terminates, `generate_report` synthesizes all gathered artifacts into a canonical 10-section structured format:

```mermaid
graph LR
    classDef step fill:#e8eaf6,stroke:#3f51b5,stroke-width:1px;
    classDef out fill:#e0f2f1,stroke:#00897b,stroke-width:2px;

    PLAN[Investigation Goal & Plan]:::step --> SYNTH[generate_report Node]
    EVID[Evidence Collected]:::step --> SYNTH
    FAIL[Failure & Recovery Audit]:::step --> SYNTH
    TRACE[Investigation Trace]:::step --> SYNTH

    SYNTH --> PYDANTIC[InvestigationReport<br/>Pydantic Model]:::out
    PYDANTIC --> JSON[JSON Export<br/>model_dump_json]:::out
    PYDANTIC --> MD[Markdown Export<br/>export_markdown]:::out
```

### Canonical Report Structure
| Section | Title | Contents |
| :--- | :--- | :--- |
| **0** | **Autonomous Goal & Plan** | High-level goal, primary hypothesis, key IoCs, milestones & status |
| **0.5**| **Failure & Recovery Audit** | Log of injected disruptions, error details, and autonomous recovery outcomes |
| **1** | **Alert Summary** | Concise executive summary of the alert and findings |
| **2** | **Alert Details** | Tabular breakdown of source IP, target IP, domain, user, severity |
| **3** | **Evidence Collected** | Detailed records of tool inputs, outputs, and provenance tags |
| **4** | **Investigation Steps** | Chronological audit trace of agent reasoning, tool calls, and decisions |
| **5** | **Findings** | Severity-ranked findings with confirmation status and supporting evidence |
| **6** | **Risk Assessment** | Numerical risk score (0–100), risk level, attack vector, affected assets |
| **7** | **Confidence & Limitations**| Confidence level, rationale, data limitations, and assumptions |
| **8** | **Recommended Actions** | Prioritized remediation steps (`IMMEDIATE`, `SHORT_TERM`, `LONG_TERM`) |
| **9** | **Final Analyst Summary** | Concluding narrative assessment and containment guidance |

---

## 6. Read-Only Safety Design

The agent is strictly engineered as a **read-only forensic investigator**:
- **No Active Blocking or Host Modification**: Tools only query telemetry feeds, logs, and reputation databases.
- **Remediation via Human-in-the-Loop Guidance**: Remediation actions are prioritized and assigned in the report for human SecOps teams to execute.
- **Safety Boundary Verification**: Verified by automated test suites ensuring no modifying shell commands or API writes can be dispatched.

---

## 7. How to View & Render These Diagrams

- **GitHub**: All Mermaid blocks render natively when viewing this markdown file on GitHub.
- **VS Code**: Install the extension `Markdown Preview Mermaid Support` to view live diagrams in preview mode (`Ctrl + Shift + V`).
- **Mermaid Live Editor**: Copy any mermaid code block into [mermaid.live](https://mermaid.live/) for high-resolution PNG/SVG export.
