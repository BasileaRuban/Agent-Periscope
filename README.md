# Agent PERI-Scope

## Process · Execution · Runtime · Interception

**See what AI agents and programs are really doing on your Windows computer.**

<p align="center">
  <a href="https://buymeacoffee.com/basilearuban"><img src="docs/images/coffee.svg" alt="Buy me a coffee" width="260"></a>
  <br>
  <em>If Agent Periscope helps you feel safe and secure while AI agents work on your computer,<br>you can support the project with a coffee. Thank you!</em>
</p>

---

## 🚀 Run it

Open PowerShell, paste the command and press Enter. Periscope opens in your browser.

### ▶️ Start

```powershell
uv run https://raw.githubusercontent.com/BasileaRuban/Agent-Periscope/main/launcher.py start
```

### ⏹️ Stop

Press `Ctrl+C` in the same window, or run this in another one:

```powershell
uv run https://raw.githubusercontent.com/BasileaRuban/Agent-Periscope/main/launcher.py stop
```

### ✨ First time on this computer?

No uv or Python yet? Use this command once. It installs uv if it is missing, and uv downloads Python. Then Periscope starts.

```powershell
if (!(Get-Command uv -ea 0)) { winget install --id astral-sh.uv -e --source winget --accept-source-agreements --accept-package-agreements; $env:Path += ';' + [Environment]::GetEnvironmentVariable('Path','User') }; uv run https://raw.githubusercontent.com/BasileaRuban/Agent-Periscope/main/launcher.py start
```

<details>
<summary><b>Good to know</b></summary>

- The first start needs an internet connection and can take a minute.
- Each start checks GitHub for a newer version. Without internet, the version already on your computer is used.
- uv is installed with Windows Package Manager (winget), which is included in current Windows 10 and 11. Without winget, [install uv](https://docs.astral.sh/uv/) yourself.
- With a copy of the project folder, run `uv run launcher.py start` in it, or open `start.cmd`.

</details>

---

## What it is

AI coding agents run commands, change files and open network connections on your behalf, often faster than you can follow. Agent Periscope shows that activity live, connects each action to the agent that caused it, and alerts you when something looks risky.

It watches ordinary programs too, so an agent does not need any special support to be visible. Everything runs and stays on your own computer.

| | |
|---|---|
| **Version** | 0.2.0 |
| **Runs on** | Windows 10 and 11 |
| **Administrator rights** | Not needed |
| **Cloud, account or AI service** | None |

![Overview screen in the dark theme, with a live scope of activity, resource use, running agents and open alerts](docs/images/overview.png)

*Overview: everything happening now, with the newest activity closest to the centre. All pictures show sample data.*

---

## What it answers

- Which agents are running, and what are they working on?
- Which commands did an agent run, and did they succeed?
- Which files did it change?
- Which internet addresses did it connect to?
- Did anything dangerous or unusual happen, and what is the evidence?
- How much CPU, memory and GPU is it using?

---

## What it can do

### Follow AI agents

| Support | Agents | What you see |
|---|---|---|
| **Full** | Claude Code, Codex | Sessions, tool calls, results, failures, duration, model and token use. Sub-agents for Claude Code |
| **Full, when connected** | Your own agents, through the Python SDK, the local API or OpenTelemetry (GenAI traces, JSON) | Sessions, tool calls and results. Handoffs through the SDK or API |
| **Recognised as programs** | Claude Desktop, Gemini CLI, OpenClaw, Copilot CLI, opencode, Goose, Aider, Cursor Agent, CrewAI, LangChain | Processes, commands, connections and resource use, but not tool calls |

You can also teach it to recognise other agents by a word in their command line.

### Watch the computer

| Area | What is recorded |
|---|---|
| **Processes and commands** | Start and end, parent and child, command line, working folder, user, duration and exit code |
| **Files** | Created, changed, renamed and deleted files in the folders you choose and the folders agents work in. Owner and permission changes on sensitive files |
| **Network** | TCP connections by program and agent, direction, address, port and duration. Listening ports |
| **Resources** | CPU, memory, GPU, disk activity, threads and handles per program. Network speed for the whole computer |

### Detect risks

25 built-in policies check new activity:

| Category | Examples |
|---|---|
| PowerShell and execution | Encoded or hidden PowerShell, scripts downloaded and run in one step, Office starting a shell |
| Destructive actions | Commands that can wipe a disk, forced deletes by an agent |
| Files | Changes to sensitive files, permission changes, bulk deletion, mass change or rename |
| Secrets and privilege | Credentials visible in a command, administrator rights under an agent |
| Network | Destinations on your deny list, unusual ports, inbound internet connections |
| Agents | Repeated identical calls, runaway tool use, repeated failures |
| Stability and resources | Crashes, restart loops, sustained high CPU, low memory, unusual use compared with normal |

Each alert separates what was **observed** from what is **inferred**, links to its evidence and suggests what to do. You can change, switch off or add exceptions to any policy, and restore earlier versions.

![Security Centre in the light theme, with an alert opened to show what was observed, what is inferred and the evidence](docs/images/security.png)

*Security Centre in the light theme: an alert with its evidence and suggested next step.*

### Explain what happened

- **Execution graph:** follow the chain from agent to session, tool call, process, file and network address.
- **Session summaries:** a short description of what each agent did, written by fixed rules.
- **Normal behaviour:** learns the usual CPU and memory use of each program and shows what stands out.
- **Honest confidence:** every link is marked confirmed, strongly inferred, suspected or unknown.

![Execution graph linking a Claude Code session to its tool calls, processes, files and network addresses](docs/images/graph.png)

*Execution graph: what one Claude Code session did, step by step.*

### Stay in control

Periscope starts in **observe mode** and cannot affect other programs. In **control mode** you can suspend, resume or terminate a process. Every action needs your approval and is written to an audit record. Windows system processes are protected.

### Screens

| Screen | Purpose |
|---|---|
| Overview | Live scope of all activity, resource use, running agents and open alerts |
| Agents | Sessions, tool calls, sub-agents and token use |
| Commands | Searchable history of commands and tool calls |
| Processes | Live process tree with resource use |
| Files | File changes and who made them, when known |
| Network | Connections and listening ports |
| Graph | How actions are connected |
| Security | Alerts, evidence and your verdict |
| Behaviour | Activity over 24 hours, session summaries and unusual resource use |
| Policies | Detection rules, exceptions and version history |
| Approvals | Waiting actions and the audit record |
| System Health | Collector status, storage, settings and export |

The interface has a dark theme, a light theme and a search for screens, processes and sessions (`Ctrl+K`). Events can be exported as JSON or CSV.

---

## Privacy

- The server only listens on `127.0.0.1`, so other computers cannot reach it.
- The interface loads nothing from the internet, and Periscope sends no telemetry.
- Prompts, replies, file contents and tool output are not stored.
- Recognised passwords, tokens and keys in commands are masked before they are saved.
- Data is kept in `%LOCALAPPDATA%\AgentPeriscope`. Activity is deleted after 7 days by default. Alerts and the audit record are kept until you delete that folder.

The only internet use is checking GitHub for a new version at each start, and downloading Periscope, uv, Python and Python packages when needed.

---

## Current limitations

**What it cannot see**

- Processes that start and end within about half a second can be missed.
- Windows does not report which program changed a file. The change is linked to an agent only when a tool call named that file. Otherwise it is shown as unknown.
- Website names appear only if Windows allows reading its DNS cache, which can need administrator rights. Otherwise you see IP addresses.
- UDP traffic, data volume per connection and the contents of encrypted traffic are not available.
- Command lines and exit codes of some Windows and administrator processes cannot be read.
- Codex logs do not name their process, so that link is marked suspected at best.

**What it cannot do**

- It does not block network connections or protect files. It detects and alerts.
- It does not detect data leaks. It can warn about a credential in a command and show where a program connected, but not what was sent.
- Detection uses fixed rules, so new or disguised attacks can be missed and harmless commands can raise alerts. An alert is a reason to look, not proof.
- Masking recognises common secret formats. An unusual one may be stored in the local command history.
- It is not a replacement for antivirus software.
- It runs only while it is open. It is not a background Windows service, and gaps are marked in the record.
- It watches one computer. There is no central view of several.
- It runs on Windows only.

---

## Timeline and future scope

The dates are targets, not promises, and may change.

| When | Stage | Scope | Status |
|---|---|---|---|
| December 2026 | **Windows version** | Monitoring, agent tracking, detection, execution graph, approved process control, dark and light interface | **Available now** |
| Q1 2027 | **Deeper Windows visibility** | Catch very short processes, better file attribution and website names, run in the background, installer | Planned |
| Q2 2027 | **Linux support** | The same monitoring and interface on common Linux distributions | Planned |
| Q3 2027 | **macOS support** | The same monitoring and interface on Mac | Planned |
| Q4 2027 | **Local AI decision model** | Finds advanced security issues and possible data leaks that fixed rules miss | Planned |
| Later | **Wider coverage** | Tool-call tracking for more agents, network blocking, several computers in one view | Under consideration |

### Local AI decision model

The planned model will run **entirely on your computer**, so no activity is sent to a cloud service. It is intended to:

- **Spot advanced security issues** by judging a whole sequence of actions, not one command at a time.
- **Identify possible data leaks**, for example an agent reading a sensitive file and then connecting to an unfamiliar address.
- **Recognise unusual agent behaviour** compared with what that agent normally does.
- **Explain its reasoning** in plain language, with links to the evidence and a confidence level.
- **Recommend a response**, such as suspending a process.

It will follow these rules:

- It only advises. It can never act by itself or bypass your policies and approval.
- It is tested silently against real activity before its advice is shown.
- It is optional. Monitoring and detection keep working without it.

---

## How it works

```text
Windows activity              Agent activity
processes, files,             Claude Code, Codex,
network, resources            SDK, OpenTelemetry
        │                             │
        └──────────────┬──────────────┘
                       ▼
        Mask secrets and link related events
                       ▼
           Check against the policies
                       ▼
          Store locally on this computer
                       ▼
     Live interface: alerts, graph, approvals
```

| Part | Technology |
|---|---|
| Monitoring and server | Python, FastAPI, Windows system functions |
| Storage | SQLite |
| Interface | HTML, CSS and JavaScript in your browser |

### Project structure

```text
Agent-Periscope/
├── apps/
│   ├── backend/             # Local server, storage and command line
│   └── desktop/             # Interface, one file per screen
├── native/
│   ├── system_api/          # Windows system functions
│   ├── collectors/          # Process, filesystem, network, resources
│   └── control_broker/      # Approved process actions
├── engine/
│   ├── event_normalizer/    # Masks secrets
│   ├── process_tracker/     # Running processes
│   ├── correlation/         # Links sessions, tool calls, processes and files
│   ├── execution_graph/
│   ├── policy_engine/       # Policies and detection
│   └── analytics/           # Session summaries
├── integrations/            # Claude Code, Codex, OpenTelemetry, agent SDK
├── shared/                  # Event formats and settings
├── tests/                   # Unit, integration and browser tests
├── docs/images/             # Pictures in this README
├── launcher.py              # Starts, updates and stops Periscope
└── start.cmd                # Installs uv if missing, then starts Periscope
```
