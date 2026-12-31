# Agent PERI-Scope
## Process · Execution · Runtime · Interception


> **Windows-first, local-first execution observability and control platform for AI agents, developer tools, scripts, applications, and operating-system processes.**

Agent Periscope provides a unified view of what is executing on a computer, what initiated it, what it does, which files and network endpoints it interacts with, how much resource it consumes, and whether its behaviour matches configured security policies.

The platform is designed to work even when an application or AI agent has no dedicated integration. Operating-system telemetry provides the universal foundation; optional integrations add semantic context such as agent sessions, tool calls, task names, and agent-to-agent handoffs.

---

## Quick start

You need Windows 10 or 11 and [uv](https://docs.astral.sh/uv/). uv downloads Python by itself if it is missing.

**Run it straight from GitHub**, without downloading the code yourself (this needs [Git](https://git-scm.com/)):

```powershell
uvx --from git+https://github.com/BasileaRuban/Agent-Periscope.git periscope
```

**Or run it from a downloaded copy:**

```powershell
git clone https://github.com/BasileaRuban/Agent-Periscope.git
cd Agent-Periscope
uv run periscope
```

Both start monitoring and open the interface in your browser. Press `Ctrl+C` to stop. If the repository is private, Git asks you to sign in to a GitHub account that has access. To get a newer version with the first command, add `--refresh` after `uvx`.

| Option | Effect |
|---|---|
| `--window` | Open in its own app window (Microsoft Edge) |
| `--port 8000` | Use a specific port. The default is 7717, or the next free one |
| `--no-browser` | Start without opening the interface |

**Everything stays on this computer.** The server only listens on `127.0.0.1`, the interface loads nothing from the internet, and there is no telemetry, account or AI service. The only download is uv fetching Python packages on first run. Data is stored in `%LOCALAPPDATA%\AgentPeriscope`. Delete that folder to remove it all.

Periscope starts in **observe mode** and cannot affect other programs. Control mode, switched on at the top right, lets you suspend, resume or terminate processes after you approve each action.

### Connect your own agent

Claude Code and Codex sessions are picked up from their local logs. Prompts, replies, file contents and tool output are not stored. For a Python agent:

```python
from integrations.agent_sdk import Agent

with Agent("invoice-bot").session() as s:
    with s.tool("search", "unpaid invoices"):
        ...
    s.handoff("email-bot")
```

Any other program can post to `/api/v1/events`, or send OpenTelemetry GenAI traces as `http/json` to `/v1/traces`. Both need the `X-Periscope-Token` header. The port and token are in `%LOCALAPPDATA%\AgentPeriscope\endpoint.json`.

### What is built, and what is not

This version runs as one Python process without administrator rights. The rest of this README is the full product specification, and it differs from this version as follows:

| Specification | This version |
|---|---|
| Rust collector service using ETW | Native Windows snapshots every 0.4 s from Python. Processes that live for less than that can be missed |
| Tauri desktop app, React | Browser interface in plain JavaScript, so no Node.js or build step is needed |
| Separate privileged broker | Process control runs with your own rights. Identity is checked again on the handle it acts on |
| Network blocking, filesystem protection | Not built. Denied destinations raise an alert but are not blocked |
| Domain names | Taken from the Windows DNS cache, which may need administrator rights. Periscope never sends lookups |
| Bytes per connection, UDP | Not available without administrator rights |
| File attribution | Only when an agent tool call names the file. Otherwise shown as unknown |
| DuckDB and Parquet archive | Not built. SQLite, 7 days by default, with JSON and CSV export |
| Gemini CLI, OpenClaw, LangChain, CrewAI | Detected as processes. Tool calls need the SDK or OpenTelemetry |
| Decision AI | Not built. Summaries and detection use fixed rules |

### Tests

```powershell
uv run --group dev pytest
uv run --group e2e pytest tests/e2e
```

The second command drives the interface in Microsoft Edge.

---

## 1. Coverage confirmation

The previous requirements document covers the eight requested domains at a high level, but **does not specify every item in your checklist as an explicit, testable requirement**. This README closes those gaps.

| Requested domain | Previous document | This README |
|---|---|---|
| AI agent monitoring | Covered, but agent-to-agent communication and failure details need stronger definition | Explicit requirements |
| Command monitoring | Partially covered through process telemetry | Explicit command, arguments, working directory, exit code and error requirements |
| File-system monitoring | Covered, but ownership and originating-process attribution need qualification | Explicit requirements and attribution limitations |
| Network monitoring | Covered, but inbound/outbound direction and transfer-volume detail need strengthening | Explicit requirements and source limitations |
| Resource monitoring | CPU, memory, disk and optional GPU covered; threads and handles not explicit | Explicit requirements |
| Security monitoring | Broad rules and alerts covered | Explicit detection scenarios |
| Execution relationship graph | Covered at a high level | Explicit entity and relationship model |
| Intelligent behaviour analysis | Future AI architecture covered | Explicit detection, explanation, prediction and governance requirements |

**Conclusion:** The architecture is directionally correct. The requirements below should be treated as the expanded baseline for implementation and acceptance testing.

Some observations cannot be guaranteed from one Windows API or one telemetry source. UEO must expose evidence quality and attribution confidence rather than imply complete visibility. In particular, file-to-process attribution, domain attribution, encrypted traffic details, and agent-to-agent semantics may require multiple sources or optional integrations.

---

## 2. Product objectives

UEO shall:

1. Monitor process and command execution across the Windows endpoint.
2. Detect and identify AI agents and common agent frameworks where evidence is available.
3. Correlate processes, commands, agents, files, network connections, and resource activity.
4. Maintain a searchable execution history and interactive relationship graph.
5. Detect suspicious, unusual, or potentially destructive behaviour.
6. Support policy-based control and approval workflows.
7. Operate locally without requiring a cloud service for core monitoring.
8. Provide stable interfaces for additional collectors, agent integrations, operating systems, and future decision-AI models.

### Design principles

- **OS-first:** core monitoring must not depend on a vendor-specific agent integration.
- **Evidence-led:** distinguish observed facts from inferred identities and relationships.
- **Least privilege:** collectors should be read-only wherever possible; privileged actions belong in a separate control broker.
- **AI-ready, not AI-dependent:** core monitoring, rules, and enforcement must work without an AI model.
- **Human-governed control:** AI can recommend actions, but deterministic policy and authorisation govern execution.
- **Privacy by default:** do not capture passwords, keystrokes, tokens, or full file contents by default.

---

## 3. Functional requirements

### 3.1 AI agent monitoring

**Objective:** Identify known and unknown agent-driven activity and associate semantic agent activity with operating-system execution.

The platform shall:

- Detect known agent applications and CLIs, including Claude Code, Codex, Gemini CLI, OpenClaw, and other tools as they become available.
- Support custom Python agents and frameworks such as LangChain and CrewAI.
- Provide a generic integration SDK and documented event contract for custom agents.
- Ingest compatible OpenTelemetry events where available.
- Identify agent name, type, executable, version where discoverable, user/session, parent process, and detection method.
- Track agent sessions, start/end times, duration, status, and failure information when exposed by an integration.
- Capture semantic tool-call lifecycle events where an integration provides them: requested, started, completed, failed, denied, or cancelled.
- Associate agent sessions and tool calls with process instances and execution sessions.
- Detect agent-to-agent handoffs or communication when semantic events are provided by the framework or integration.
- Infer possible relationships from process and network evidence when semantic events are unavailable, but label them as inferred rather than confirmed.
- Show identity confidence: confirmed, strongly inferred, suspected, or unknown.
- Preserve the evidence behind agent identification and process association.

**Important limitation:** A generic OS monitor can observe processes and some IPC/network activity, but cannot always know that one agent semantically delegated a task to another. Reliable semantic agent-to-agent tracing requires framework hooks, an SDK, OpenTelemetry instrumentation, or an application-specific adapter.

### 3.2 Command monitoring

**Objective:** Maintain a traceable history of commands and scripts executed on the endpoint.

The platform shall:

- Capture process launches and exits.
- Record executable path, process ID, stable process-instance ID, parent process, user/session, start time, and end time.
- Capture command-line arguments where available and permitted by privacy settings.
- Capture working directory where available through an integration, shell wrapper, or supported telemetry source.
- Track parent and child process relationships, including shell-to-script and agent-to-tool execution chains.
- Record exit code and termination status where available.
- Record execution duration.
- Capture error output only when an explicit shell/agent integration provides it; do not assume OS process telemetry exposes stderr.
- Maintain searchable command execution history.
- Identify shell and scripting environments, including PowerShell, cmd.exe, Python, Node.js, and other runtimes.
- Support redaction of secrets and sensitive arguments.
- Distinguish a process launch from a semantic command or tool call.

**Important limitation:** Windows process-start telemetry commonly exposes the command line, but working directory and stdout/stderr are not universally available from passive OS monitoring. Use optional shell/agent instrumentation or wrappers for those fields.

### 3.3 File-system monitoring

**Objective:** Track file and directory changes and associate them with the responsible process when evidence supports attribution.

The platform shall:

- Detect file and directory creation, modification, rename, and deletion.
- Track path, timestamp, operation, volume, and file identity where available.
- Monitor configurable directories and sensitive paths.
- Track file owner and security descriptor/ACL changes where configured and supported.
- Associate file activity with originating process, user, and execution session where reliable telemetry supports it.
- Track attribution confidence and evidence source.
- Detect bulk deletion, mass modification, mass rename, and rapid file rewrite patterns.
- Detect changes to configured sensitive files and directories.
- Support file metadata baselines and optional hashes for selected paths.
- Support allowlists, exclusions, and alert suppression.
- Avoid collecting file contents by default.

**Important limitation:** Windows change notifications and the NTFS USN Journal can identify filesystem changes but do not, by themselves, reliably identify the process responsible for every change. Strong per-operation attribution may require additional telemetry or, in a later advanced release, a carefully designed and signed filesystem minifilter driver.

### 3.4 Network monitoring

**Objective:** Understand network activity by process, execution session, and destination.

The platform shall:

- Detect inbound and outbound connection activity where supported by the selected telemetry provider.
- Record local and remote IP addresses, ports, protocol, timestamps, and connection lifecycle.
- Associate connections with process instances when reliable evidence is available.
- Enrich remote IPs with domain information when DNS or other trustworthy evidence is available.
- Record data sent/received or connection byte counts where the telemetry source exposes them.
- Identify unexpected external connections using configurable policies and baselines.
- Support allowlists, denylists, destination categories, and alert rules.
- Display connection history by process, agent, session, destination, and time.
- Record whether a connection was observed, blocked, allowed, or had an unknown enforcement result.
- Integrate with supported Windows Firewall or Windows Filtering Platform controls for configured enforcement.

**Important limitations:**
- A remote IP does not always map uniquely to a domain.
- DNS caching, encrypted DNS, proxies, VPNs, CDNs, and shared hosting can make domain attribution incomplete.
- Encrypted network traffic must not be represented as inspected payload content.
- Byte counts and process attribution vary by telemetry provider.
- Blocking must be performed by an actual enforcement mechanism, not by a passive event collector.

### 3.5 Resource monitoring

**Objective:** Measure resource use at process, agent, execution-session, and system level.

The platform shall monitor:

- CPU utilisation per process and system-wide.
- RAM and working-set/private-memory metrics per process where available.
- GPU utilisation and GPU memory where hardware and vendor interfaces expose the metrics.
- Disk read/write operations and I/O volume where available.
- Network throughput and connection counts where available.
- Thread counts.
- Handle counts.
- Process and agent execution duration.
- Resource consumption over time.
- Configurable sampling intervals and aggregation windows.
- Resource thresholds and sustained-usage alerts.
- Resource summaries grouped by agent and execution session.

**Implementation note:** GPU metrics are hardware/API dependent. Thread and handle counts can be sampled through Windows process APIs. Sampling must be configurable to avoid excessive monitoring overhead.

### 3.6 Security monitoring

**Objective:** Identify suspicious, unauthorised, or potentially destructive execution behaviour.

The platform shall provide configurable detections for:

- Suspicious PowerShell execution patterns and command-line combinations.
- Unexpected use of scripting engines, shells, interpreters, and system utilities.
- Unauthorised or unexpected access to configured sensitive paths.
- Unusual changes to file ownership, permissions, or ACLs.
- Credential and secret exposure risks in command arguments, logs, agent payloads, or monitored file metadata.
- Unexpected privilege changes or elevated process execution where observable.
- Suspicious parent-child process chains.
- Unusual outbound or inbound network connections.
- Bulk deletion, mass modification, and destructive filesystem patterns.
- Unexpected process termination or repeated process restarts.
- Excessive agent tool calls, repeated failures, loops, or runaway execution.
- Unusual resource consumption or sudden changes from a learned baseline.

Each alert shall include:

- Alert ID and timestamp.
- Severity and status.
- Detection rule/model and version.
- Affected process, agent, file, endpoint, or execution session.
- Evidence event references.
- Observed facts versus inferred conclusions.
- Confidence and attribution quality.
- Recommended investigation or response.
- Policy and enforcement outcome, if any.

**Important limitation:** Detecting a secret pattern is not the same as proving a credential was exposed externally. The platform should report a potential exposure risk and the evidence supporting it.

### 3.7 Execution relationship graph

**Objective:** Reconstruct how an execution started and how activity propagated across processes, agents, files, and network endpoints.

The graph shall represent:

**Entities**
- Machine and user/session.
- Agent and agent session.
- Execution session.
- Process instance.
- Command/tool call.
- File and directory.
- Network endpoint and connection.
- Policy, alert, and decision.

**Relationships**
- Agent initiated execution session.
- Agent session invoked tool/command.
- Process spawned child process.
- Process created, modified, renamed, or deleted file.
- Process opened or established network connection.
- Agent delegated to or communicated with another agent.
- Policy matched an event or entity.
- Decision recommended or authorised an action.

The graph shall:

- Support time-bounded exploration.
- Show parent-child process ancestry.
- Connect process activity to files and network connections.
- Connect semantic agent events to operating-system processes.
- Display relationship provenance and confidence.
- Show unknown or missing links rather than fabricate relationships.
- Support search, filtering, zoom, expansion, and event drill-down.
- Handle delayed and out-of-order events.
- Preserve historical relationships after a process exits.

### 3.8 Intelligent behaviour analysis

**Objective:** Identify patterns that are difficult to detect using isolated rules and provide evidence-based explanations.

The platform shall support a staged intelligence architecture:

**Initial deterministic capabilities**
- Threshold and sequence rules.
- Known suspicious process-chain patterns.
- Bulk file-operation detection.
- Unexpected destination and execution policy checks.
- Agent loop and excessive tool-call detection.

**Later statistical/ML capabilities**
- Per-process and per-agent resource baselines.
- Unusual command-sequence detection.
- Behavioural anomaly scoring.
- Process-tree and execution-sequence anomaly detection.
- Unusual file and network activity detection.
- Risk prioritisation based on historical patterns.

**Future decision-AI capabilities**
- Explain what an agent appears to be doing using linked event evidence.
- Summarise an execution session in plain language.
- Identify unusual or suspicious execution patterns.
- Explain why a command, process chain, or destination is unusual.
- Predict potentially destructive actions from observed sequences and context.
- Recommend a response and explain its expected impact.
- Propose policy improvements based on reviewed incidents.

AI output must:
- Reference existing evidence event IDs.
- Separate facts, inferences, predictions, and recommendations.
- Include model name/version, confidence, and assessment time.
- Return a validated structured response, not executable free-form commands.
- Be evaluated in shadow mode before it influences operational decisions.
- Never bypass deterministic policy, permissions, or human approval.

---

## 4. Architecture

### 4.1 High-level architecture

```text
                    WINDOWS ENDPOINT
┌─────────────────────────────────────────────────────────────┐
│                                                             │
│  Applications / Agents / Shells / Scripts / Services        │
│      │                                                      │
│      ├── Claude Code, Codex, Gemini CLI, OpenClaw            │
│      ├── Python agents, LangChain, CrewAI                    │
│      └── PowerShell, CMD, Python, Node.js, other processes   │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │ Native Windows Collector Service (Rust)               │  │
│  │ Process | File | Network | Resource | Security         │  │
│  └──────────────────────────┬────────────────────────────┘  │
│                             │                               │
│  ┌──────────────────────────▼────────────────────────────┐  │
│  │ Event Normalisation and Enrichment                    │  │
│  │ Canonical schema | Redaction | Validation | Dedup     │  │
│  └──────────────────────────┬────────────────────────────┘  │
│                             │                               │
│  ┌──────────────────────────▼────────────────────────────┐  │
│  │ Correlation and Execution Graph                       │  │
│  │ Process ancestry | Agent sessions | File/network links│  │
│  └──────────────────────────┬────────────────────────────┘  │
│                             │                               │
│  ┌──────────────────────────▼────────────────────────────┐  │
│  │ Rules, Alerts and Policy Engine                       │  │
│  └──────────────────────────┬────────────────────────────┘  │
│                             │                               │
│  ┌──────────────────────────▼────────────────────────────┐  │
│  │ FastAPI Backend + Local Event/Analytics Storage       │  │
│  └──────────────────────────┬────────────────────────────┘  │
│                             │ REST / WebSocket              │
│  ┌──────────────────────────▼────────────────────────────┐  │
│  │ React + TypeScript Desktop UI (Tauri)                 │  │
│  └───────────────────────────────────────────────────────┘  │
│                                                             │
│  Optional Agent SDK / Integrations ───────► Event Pipeline  │
│                                                             │
│  Future Decision-AI ─► Policy Gate ─► Approval ─► Broker    │
│                                                             │
│  Separate Privileged Control Broker (Rust Windows Service)  │
└─────────────────────────────────────────────────────────────┘
```

### 4.2 Component responsibilities

| Component | Responsibility |
|---|---|
| Windows collector service | Collect OS telemetry and report source health |
| Process collector | Process lifecycle, ancestry, thread and handle information |
| Filesystem collector | File/directory change events and available attribution |
| Network collector | Connection metadata, direction, endpoint and available counters |
| Resource collector | CPU, memory, disk, network and optional GPU metrics |
| Security collector | Relevant Windows security and audit telemetry |
| Agent adapters | Semantic agent identity, sessions, tool calls and handoffs |
| Event normaliser | Convert provider events to a versioned canonical schema |
| Correlation engine | Link process, agent, file, network and session events |
| Execution graph | Maintain queryable entities and relationships |
| Rules/policy engine | Deterministic detections and policy decisions |
| API backend | Queries, configuration, approvals, streaming and export |
| Desktop UI | Live monitoring, history, graph, alerts and policy controls |
| Control broker | Execute narrow, authorised OS actions |
| Future model gateway | Route model requests and validate structured AI outputs |

### 4.3 Recommended Windows telemetry sources

| Capability | Candidate technology/source |
|---|---|
| Process lifecycle | ETW kernel process providers and Windows process APIs |
| Command line | Process-start telemetry and supported instrumentation |
| Working directory | Agent/shell instrumentation or controlled wrappers where needed |
| Exit code | Process lifecycle telemetry or integration instrumentation |
| File changes | NTFS USN Journal, ReadDirectoryChangesW; optional future minifilter |
| Network connections | ETW, Windows Filtering Platform, Windows Firewall telemetry |
| Network enforcement | Windows Firewall / WFP |
| CPU and memory | Windows process APIs and performance counters |
| Threads and handles | Windows process APIs |
| GPU | DXGI and supported vendor/Windows GPU performance interfaces |
| Security events | Windows Event Log and configured audit providers |
| Agent semantics | Agent hooks, SDKs, framework callbacks, OpenTelemetry and adapters |

Telemetry capabilities and permissions must be tested on each supported Windows build. No single source should be assumed to provide every field.

---

## 5. Recommended technology stack

| Layer | Technology | Purpose |
|---|---|---|
| Native collector | **Rust** | High-performance Windows telemetry service |
| Windows integration | `windows-rs`, ETW, Windows APIs | Process, file, network and resource collection |
| Privileged broker | **Rust Windows service** | Restricted and audited enforcement |
| Backend | **Python + FastAPI** | API, orchestration, policies, analytics integration |
| Validation | **Pydantic** | API and event validation |
| Frontend | **React + TypeScript + Vite** | Monitoring dashboard and graph UI |
| Desktop shell | **Tauri 2** | Native Windows desktop application |
| Live updates | WebSockets | Real-time dashboard updates |
| Local transactional store | **SQLite (WAL mode)** | Configuration, policies, alerts and recent event index |
| Analytics | **DuckDB** | Historical queries and feature generation |
| Archive | **Parquet** | Compressed event history and future model datasets |
| Event contracts | JSON Schema initially; Protobuf if justified | Versioned cross-component event format |
| Graph UI | React Flow or equivalent | Interactive execution relationship graph |
| Testing | Pytest, Rust tests, Playwright | Unit, integration and end-to-end tests |
| Packaging | Signed Windows installer, MSIX/MSI | Installation and updates |
| Future AI | Provider-neutral model gateway | Local or remote model inference behind a stable contract |

### Technology decisions to defer

- Kafka, RabbitMQ, or Valkey: add only when measured throughput or distributed deployment justifies them.
- Kubernetes and microservices: unnecessary for the single-device MVP.
- Neo4j: not required initially; indexed relational entities and relationships are sufficient.
- Custom kernel drivers: do not introduce until user-mode limitations are proven and a driver security programme exists.
- Mandatory cloud inference: avoid; local monitoring and deterministic policy must remain functional offline.

---

## 6. Canonical event schema

Every collector and integration must emit a common, versioned event envelope.

```json
{
  "event_id": "uuid",
  "schema_version": "1.0",
  "event_type": "PROCESS_START",
  "event_time_utc": "2026-12-31T10:00:00Z",
  "observed_time_utc": "2026-12-31T10:00:00Z",
  "machine_id": "machine-id",
  "user_id": "user-sid",
  "source_provider": "windows-etw",
  "source_event_id": "provider-event-id",
  "process_instance_id": "stable-process-instance-id",
  "parent_process_instance_id": "parent-instance-id",
  "execution_session_id": "session-id",
  "agent_id": null,
  "agent_session_id": null,
  "attributes": {},
  "attribution_confidence": "confirmed",
  "evidence_references": [],
  "severity": "info"
}
```

### Required event categories

- `PROCESS_START`, `PROCESS_EXIT`
- `COMMAND_START`, `COMMAND_RESULT`
- `AGENT_SESSION_START`, `AGENT_SESSION_END`
- `AGENT_TOOL_CALL`, `AGENT_HANDOFF`
- `FILE_CREATE`, `FILE_MODIFY`, `FILE_RENAME`, `FILE_DELETE`
- `NETWORK_CONNECT`, `NETWORK_DISCONNECT`, `NETWORK_COUNTER`
- `RESOURCE_SAMPLE`
- `SECURITY_ALERT`, `POLICY_MATCH`, `POLICY_DECISION`
- `CONTROL_REQUEST`, `CONTROL_RESULT`
- `COLLECTOR_HEALTH`, `TELEMETRY_GAP`

Use a stable process-instance ID based on process lifetime evidence, not PID alone. PIDs can be reused.

---

## 7. Security and control requirements

The product has two distinct operating capabilities:

### Observe

- Collect telemetry.
- Build execution relationships.
- Detect patterns.
- Generate alerts and recommendations.
- Never claim an operation was blocked merely because it was detected.

### Control

- Terminate, suspend, or resume selected processes where permitted.
- Restrict network activity using supported Windows enforcement controls.
- Apply selected filesystem protections using supported OS controls.
- Request approval through agent/shell integrations where available.
- Record every request, authorisation, enforcement result and failure.

### Mandatory safeguards

- Separate the unprivileged UI from the privileged broker.
- Authenticate local IPC and restrict it using Windows ACLs.
- Expose only allowlisted control operations.
- Revalidate process identity immediately before acting to reduce PID-reuse and time-of-check/time-of-use risks.
- Protect critical Windows processes and services.
- Require explicit approval for high-impact actions by default.
- Provide observe-only simulation, emergency disable and policy rollback.
- Keep an audit record for every control decision.
- Treat AI output as untrusted input.
- Never allow an AI model to invoke the privileged broker directly.

---

## 8. Scalability and future extensibility

### Single-device scalability

- Bounded event queues and backpressure.
- Separate priority handling for security/control events and high-frequency resource samples.
- Batch persistence and aggregate high-frequency metrics.
- Configurable sampling and source filtering.
- Indexed process-instance and event relationships.
- Partitioned Parquet archives for long-term history.
- Explicit event-loss, delay, and queue-depth metrics.

### Multi-device evolution

The architecture should later support:

- A local collector/agent on each endpoint.
- Secure device enrolment and mutual authentication.
- Tenant-aware central ingestion.
- Central search and fleet dashboards.
- Policy distribution with local enforcement.
- Local buffering and offline operation.
- Central audit anchoring and model evaluation.

The local endpoint must remain capable of safe monitoring and enforcement when disconnected from the central service.

### Cross-platform evolution

Keep the canonical event schema and integration contracts platform-neutral. Add separate OS collectors for Linux and macOS rather than trying to force Windows telemetry mechanisms onto other platforms.

---

## 9. Future decision-AI architecture

Decision-AI is a future extension, not a prerequisite for the MVP.

```text
Canonical Events + Execution Graph
                |
                v
      Feature and Context Builder
                |
                v
          Model Gateway
                |
                v
     Decision-AI Model / ML Model
                |
                v
     Structured Risk Assessment
                |
                v
       Deterministic Policy Gate
                |
         +------+------+
         |             |
         v             v
    Human Approval   Reject / Alert
         |
         v
  Privileged Control Broker
         |
         v
  Verified OS Enforcement
         |
         v
      Audit Record
```

### Future AI capabilities

- Explain what an agent is doing based on its execution evidence.
- Summarise commands and tool calls within a session.
- Detect unusual command sequences and process relationships.
- Identify suspicious or destructive behaviour.
- Predict potentially destructive actions from context and historical patterns.
- Prioritise alerts and recommend responses.
- Detect agent loops and runaway tool invocation.
- Recommend policy improvements.

### Model output contract

The model must return structured output such as:

```json
{
  "assessment_id": "assessment-id",
  "model_name": "ueo-risk-assessor",
  "model_version": "0.1.0",
  "input_event_ids": ["event-1", "event-2"],
  "risk_category": "potentially_destructive_activity",
  "risk_score": 0.91,
  "confidence": 0.78,
  "explanation": "Evidence-based explanation",
  "evidence_references": ["event-1", "event-2"],
  "recommended_action": "request_approval",
  "requires_human_approval": true
}
```

The policy gate must verify that referenced events exist, the proposal is within scope, the action is permitted, and any required approval has been obtained.

### AI maturity levels

| Level | Capability | Governance |
|---|---|---|
| A0 | Observe and explain | No action |
| A1 | Recommend responses | Human decides |
| A2 | Bounded automation | Only pre-approved low-impact actions through deterministic policy |
| A3 | High-impact autonomous action | Not a default product capability; requires a separate safety case |

### Prepare for AI from the first release

Preserve:
- Event provenance and source identity.
- Process and execution relationships.
- Timestamps and sequence information.
- Attribution confidence.
- Policy decisions and enforcement outcomes.
- Human-reviewed alert labels and resolutions.

These become valuable model features and evaluation data later.

---

## 10. User interface requirements

| Screen | Main capabilities |
|---|---|
| Overview | Active agents/processes, CPU/RAM/GPU, network, alerts and collector health |
| Agent Monitor | Agent identity, sessions, tool calls, duration, failures and handoffs |
| Command Monitor | Command history, arguments, working directory where available, parent/child, exit code |
| Process Explorer | Process tree, executable details, resources, threads, handles and actions |
| File Monitor | File changes, sensitive paths, ownership/ACL changes, attribution and bulk activity |
| Network Monitor | Inbound/outbound connections, endpoints, domains where known, ports, protocol and volume |
| Security Centre | Alerts, evidence, severity, policy matches and response history |
| Execution Graph | Agent → command → process → child process → file/network relationships |
| Behaviour Analysis | Baselines, anomaly scores, explanations and AI recommendations when available |
| Policy Manager | Rules, observe mode, approvals, exceptions, activation and rollback |
| System Health | Collector health, event rates, queue depth, storage and dropped-event diagnostics |

---

## 11. API domains

Suggested versioned API namespaces:

```text
/api/v1/system
/api/v1/processes
/api/v1/commands
/api/v1/agents
/api/v1/agent-sessions
/api/v1/execution-sessions
/api/v1/events
/api/v1/files
/api/v1/network
/api/v1/resources
/api/v1/alerts
/api/v1/policies
/api/v1/approvals
/api/v1/control
/api/v1/audit
/api/v1/models
```

Use REST for queries and configuration, WebSockets for live events, pagination for historical queries, and idempotency keys for control requests.

---

## 12. Implementation roadmap

Indicative roadmap for a small experienced engineering team. Actual duration depends on Windows telemetry validation, security review, and the depth of enforcement required.

| Phase | Focus | Deliverables |
|---|---|---|
| 1. Foundation | Service and contracts | Rust service, secure IPC, event schema, SQLite, React/Tauri shell |
| 2. Process and command | Execution visibility | Process lifecycle, ancestry, command line, process history, available exit status |
| 3. Filesystem | File visibility | File/directory changes, sensitive path monitoring, attribution confidence |
| 4. Network and resources | Endpoint visibility | Connection metadata, CPU/RAM, disk I/O, threads, handles, optional GPU |
| 5. Agent integrations | Semantic context | Agent adapters, SDK, sessions, tool calls, handoffs where exposed |
| 6. Correlation | Execution graph | Agent/process/file/network relationships and timeline |
| 7. Security | Detection | PowerShell patterns, sensitive file rules, bulk operations, alerts |
| 8. Control | Safe enforcement | Privileged broker, process actions, network controls, approvals and audit |
| 9. Intelligence | AI-ready foundation | Feature builder, model gateway, shadow evaluation and structured proposals |
| 10. Production | Hardening | Installer, signing, performance, recovery, documentation and release validation |

### MVP acceptance criteria

- Process starts/exits and parent-child relationships are visible.
- Command-line information is captured with privacy controls.
- File changes are visible with honest attribution confidence.
- Network connection metadata is visible with direction where supported.
- CPU and memory are visible; threads and handles are tracked.
- GPU metrics are available on supported hardware or clearly marked unavailable.
- At least one agent integration provides semantic session/tool-call events.
- Generic unintegrated applications remain observable through OS telemetry.
- Execution graph links agents, processes, files, and network activity where evidence supports it.
- Security rules can detect defined test scenarios.
- Observe mode and control mode are distinct.
- Every privileged action is authorised and audited.
- Telemetry gaps and collector failures are visible.
- Core monitoring works without an AI model or cloud connection.

---

## 13. Repository structure

What exists now. Python folder names use underscores, because Python cannot import names with hyphens.

```text
Agent-Periscope/
├── apps/
│   ├── desktop/                 # Browser interface: HTML, CSS and JavaScript, one file per screen
│   └── backend/                 # FastAPI server, routes, SQLite storage and command line
├── native/
│   ├── system_api/              # Windows system functions
│   ├── control_broker/          # Approved process actions
│   └── collectors/
│       ├── process/             # Also records commands
│       ├── filesystem/
│       ├── network/
│       └── resources/
├── engine/
│   ├── runtime.py               # Event pipeline
│   ├── event_normalizer/
│   ├── process_tracker/
│   ├── correlation/
│   ├── execution_graph/
│   ├── policy_engine/           # Policies and security detection
│   └── analytics/
├── integrations/
│   ├── signatures.py            # Recognises Gemini CLI, OpenClaw, LangChain, CrewAI and others
│   ├── claude_code/
│   ├── codex/
│   ├── opentelemetry/
│   └── agent_sdk/
├── shared/
│   ├── schemas/
│   └── api_contracts/
└── tests/
    ├── unit/
    ├── integration/
    └── e2e/
```

Planned, not built yet: `ai/`, `deployment/`, `docs/`, `shared/protocol/`, `tests/security/`, `tests/performance/`, and separate adapters for Gemini CLI, OpenClaw, LangChain and CrewAI.

---

## 14. Key engineering risks and limitations

1. **Agent discovery:** New or custom agents may not have unique process signatures. Use optional SDK instrumentation and confidence labels.
2. **Agent-to-agent communication:** Semantic handoffs require framework-level integration; OS-level process/network observations alone may not prove delegation.
3. **Working directory and stderr:** Not consistently available through passive process telemetry; use wrappers or integrations where required.
4. **File attribution:** Change journals do not always identify the process responsible; advanced attribution may require a minifilter.
5. **Domain attribution:** IP-to-domain mapping is not guaranteed, especially with proxies, VPNs and encrypted DNS.
6. **GPU metrics:** Hardware and driver support varies.
7. **Security detection:** Suspicious patterns are indicators, not proof of malicious intent.
8. **Driver development:** Kernel components increase signing, compatibility, stability and security costs; defer until necessary.
9. **AI predictions:** Predictions are probabilistic and must be presented with confidence and evidence, not as certainty.
10. **Administrator compromise:** Local tamper-evident logs cannot be guaranteed immutable against an attacker with full administrator or kernel control.

---

## 15. Definition of done

UEO is ready for its first production-oriented Windows release when:

- The eight monitoring domains have implemented, testable requirements.
- The system can observe both integrated and non-integrated applications.
- Event relationships are evidence-backed and confidence-labelled.
- Collector health and telemetry loss are observable.
- Performance and storage targets have been benchmarked on documented hardware.
- Control actions are isolated, authorised, reversible where possible, and audited.
- Privacy, redaction, retention, and uninstall behaviour are documented.
- The application can operate without cloud connectivity and without AI.
- Future AI can be added through the model gateway and policy gate without changing the collector architecture.

---

## 16. Product positioning

**Universal Execution Observatory** is not merely an AI-agent activity viewer. It is a universal execution observability and control platform.

Its differentiator is the correlation of operating-system evidence with optional agent-level semantics:

**Agent → Session → Tool/Command → Process → Child Process → File / Network / Resource Activity → Security Assessment → Policy Decision**

This makes the platform useful for AI agents, developer tools, scripts, ordinary desktop applications, and future autonomous systems—without depending on any single agent vendor.
