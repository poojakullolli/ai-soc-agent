# AI SOC Alert Investigation Agent — System Design Write-Up

## 1. Architecture & Design Rationale
The AI SOC Alert Investigation Agent is architected as an autonomous, read-only cybersecurity investigation assistant powered by **LangGraph** (`StateGraph`) and **OpenAI GPT-4o**. LangGraph was chosen over rigid sequential chains or unregulated autonomous loops because cybersecurity operations demand explicit state machine guarantees, deterministic safety bounds, and transparent auditing. The agent maintains a centralized TypedDict state (`AgentState`) carrying message histories, parsed Indicators of Compromise (IoCs), dynamic sub-goal milestones, tool execution records, and fault logs. Crucially, the system is strictly read-only: tools query host telemetry, network proxy logs, and threat intelligence feeds without executing active blocking or system-modifying operations, leaving remediation containment actions to prioritized human-in-the-loop decisions.

## 2. Problem Decomposition Strategy
Upon ingesting an unstructured or semi-structured cybersecurity alert alongside an optional natural-language objective, the agent enters the `plan_investigation` node before taking any action. Rather than blindly dispatching tools, the LLM evaluates the alert context against its objective to generate an **Autonomous Investigation Plan**. This plan formulates:
1. A **Primary Threat Hypothesis** establishing the suspected intrusion vector (e.g., credential harvesting vs. external brute-force).
2. Decomposed **Milestones & Sub-Goals** (`SG-1`, `SG-2`, `SG-3`), each assigned a target tool and measurable completion criterion.
3. Extracted **Key IoCs** and an anticipated tool sequence.
As the investigation progresses, milestone statuses update dynamically (`PENDING` $\rightarrow$ `COMPLETED`), giving analysts immediate visibility into the agent's strategic intent across both the CLI and Streamlit UI.

## 3. Dynamic Tool Orchestration & Multi-Turn Reasoning
Tool execution operates via genuine LLM function calling (`bind_tools`) governed by a ReAct-style loop:
$$\text{Analyze Alert} \longrightarrow \text{Execute Tools} \longrightarrow \text{Observe Output} \longrightarrow \text{Reason \& Re-Plan}$$
The LLM dynamically selects tools (`lookup_ip_reputation`, `analyze_logs`, `investigate_domain`, `analyze_security_evidence`) based strictly on evidence accumulated in prior turns. Hardcoded tool sequences are prohibited. Stopping conditions are enforced deterministically: the agent terminates when the LLM concludes sufficient evidence has been gathered (`should_continue = False`), when an unrecoverable error occurs, or when the safety guardrail (`MAX_ITERATIONS = 5`) is reached.

## 4. Failure Handling, Simulation & Autonomous Recovery
Real-world SOC environments frequently suffer from upstream API timeouts, rate limits, and network partitions. To satisfy enterprise resilience requirements, the agent incorporates a **Failure Simulation & Autonomous Recovery Engine**:
- **Simulation Interceptor (`execute_tools`):** Configurable via UI toggles or CLI flags (`--simulate-failure`), the interceptor simulates transient disruptions (`TIMEOUT`, `RATE_LIMIT`, `SERVICE_UNAVAILABLE`) with controlled trigger counts.
- **Autonomous Detection & Pivot (`observe_and_reason`):** When a tool fails, the error is returned as evidence. The LLM detects the disruption, reviews its goals, and selects an appropriate recovery strategy:
  1. *Alternative Tool Selection:* Dynamically pivoting to an alternate data source (e.g., pivoting from external IP reputation to internal host authentication telemetry).
  2. *Retry:* Re-executing transient requests once backoff clearance is achieved.
  3. *Graceful Degradation:* Continuing the investigation with partial evidence while recording caveats.
- **Audit Logging:** Every disruption and recovery is logged with an event ID, recovery status (`RECOVERED`), and embedded into Section 0.5 and Section 7 of the final report.

## 5. Production Trade-offs & Future Work
- **Local Threat Intelligence Caching vs. Live Feeds:** The current prototype leverages high-fidelity simulated feeds for reproducibility. In production, an asynchronous Redis/Vector DB cache for WHOIS and AbuseIPDB would reduce latency and protect rate limits.
- **Parallel vs. Sequential Tool Dispatch:** The agent currently dispatches tool calls sequentially per turn to preserve strict causal audit trails. Parallel execution via `asyncio.gather` could accelerate high-volume triage.
- **Human-in-the-Loop Active Remediation:** While read-only safety prevents unintended outages, future iterations could integrate gated approval webhooks (Slack/Teams) allowing analysts to authorize agent-suggested firewall blocks or credential revocations with one click.
