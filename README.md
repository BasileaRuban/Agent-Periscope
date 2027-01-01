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

Open **PowerShell** or **Command Prompt**, paste the command and press Enter. Every command here works in both. Periscope opens in your browser.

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

No uv or Python yet? Use this command once, as one line. It installs uv if it is missing, and uv downloads Python. Then Periscope starts.

```powershell
powershell -NoProfile -Command "if (!(Get-Command uv -ea 0)) { winget install --id astral-sh.uv -e --source winget --accept-source-agreements --accept-package-agreements; Set-Item Env:Path ([Environment]::GetEnvironmentVariable('Path') + ';' + [Environment]::GetEnvironmentVariable('Path','User')) }; uv run https://raw.githubusercontent.com/BasileaRuban/Agent-Periscope/main/launcher.py start"
```

<details>
<summary><b>Good to know</b></summary>

- The first start needs an internet connection and can take a minute.
- Each start checks GitHub for a newer version. Without internet, the version already on your computer is used.
- uv is installed with Windows Package Manager (winget), which is included in current Windows 10 and 11. Without winget, [install uv](https://docs.astral.sh/uv/) yourself.
- The terminal shows the version and a link with `#key=` in it. That is your private access key for the page. See [Access key, password and recovery key](#access-key-password-and-recovery-key).
- While Periscope runs, it has an icon near the clock. Left-click to open it, right-click to stop it. Add `--no-notifications` to start without the icon and notifications.
- With a copy of the project folder, run `uv run launcher.py start` in it, or open `start.cmd`.

</details>

---

## What it is

AI coding agents run commands, change files and open network connections on your behalf, often faster than you can follow. Agent Periscope shows that activity live, connects each action to the agent that caused it, and alerts you when something looks risky.

It watches ordinary programs too, so an agent does not need any special support to be visible. Everything runs and stays on your own computer.

| | |
|---|---|
| **Version** | 0.4.1 |
| **Runs on** | Windows 10 and 11 |
| **Administrator rights** | Not needed |
| **Cloud, account or AI service** | None |
| **License** | [Apache 2.0](LICENSE) |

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
| **Full** | Claude Code, Codex, GitHub Copilot (Copilot CLI and the agent in VS Code) | Sessions, tool calls, results, failures, duration, sub-agents, model and token use. Copilot Chat in earlier VS Code versions does not report model or tokens |
| **Full, when connected** | Your own agents, through the Python SDK, the local API or OpenTelemetry (GenAI traces, JSON) | Sessions, tool calls and results. Handoffs through the SDK or API |
| **Commands** | Claude Desktop, Gemini CLI, Qwen Code, OpenClaw, opencode, Goose, Aider, Cline CLI, Kilo Code CLI, Continue CLI, Amp, Auggie, Factory Droid, Crush, OpenHands, Docker Agent, CrewAI, LangChain | A session for each running agent, the shell commands it starts with their result, processes, connections and resource use. Not its other tool calls, model or tokens |
| **Commands, shared terminal** | Cursor, Windsurf, Antigravity, Kiro, Trae | The terminals and programs the editor starts. You and the agent share the terminal, so these are marked suspected |

**Your agent is not listed?** Add it under **System Health** with a word from its command line. It then gets sessions and commands like the others.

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
| Destructive actions | Commands that can wipe a disk, forced deletes, discarded version-control work |
| Files | Changes to sensitive files, permission changes, bulk deletion, mass change or rename |
| Secrets and privilege | Credentials visible in a command, programs with administrator rights |
| Network | Destinations on your deny list, unusual ports, inbound internet connections |
| Agents | Repeated identical calls, runaway tool use, repeated failures |
| Stability and resources | Crashes, repeated failures, sustained high CPU, low memory, unusual use compared with normal |

Each alert separates what was **observed** from what is **inferred**, links to its evidence and suggests what to do. You can change, switch off or add exceptions to any policy, and restore earlier versions.

![Security Centre in the light theme, with an alert opened to show what was observed, what is inferred and the evidence](docs/images/security.png)

*Security Centre in the light theme: an alert with its evidence and suggested next step.*

### Policies and approvals

> [!IMPORTANT]
> **Policies alert you. They do not block anything.**
>
> - All 25 policies are switched on and set to **Alert only**. Turning on control mode does not change that.
> - Periscope sees a command **after it has started**. It does not ask before an agent runs a command, and a quick command may finish before you can react.
> - To get approval requests, you must change a policy's response yourself, as shown below.

**What the policies cover**

- **22 of the 25 policies cover any program**, not only AI agents. File policies cover the folders you watch and your sensitive list. The other three are about agent tool calls, which ordinary programs do not have.
- **Forced delete** and **Program with administrator rights** use low severity for ordinary programs, because people and installers do this too. The same action by an AI agent keeps its higher severity.
- An agent's alert is never merged into a lower alert from another program.

**How you are told**

- Every alert is listed in the **Security Centre**.
- **High and critical alerts also show a Windows notification**, even when the Periscope page is closed. Periscope itself must be running. Click the notification to open the Security Centre.
- After three notifications in a minute, the rest are counted and announced together. No alert is dropped.
- You can switch notifications off under **System Health**. Windows can also hide them, for example in Do not disturb.

**Repeated failures**

Periscope says what really happened: one program that keeps restarting, one command that keeps failing, or several different commands that failed close together. The alert shows the exit codes and the program that started them. One case does not alert: `backgroundTaskHost.exe` ending with code 1, which is normal in Windows. It is still recorded, and any other code from it does alert.

**What each response does**

| Response | When the policy finds something |
|---|---|
| **Alert only** (default) | You get an alert. Nothing else happens |
| **Propose suspend** | You get an alert and a request to pause the process |
| **Propose terminate** | You get an alert and a request to close the process. Unsaved work in it is lost |

**What each mode does**

| | Observe mode (default) | Control mode |
|---|---|---|
| Alerts | Yes | Yes |
| You approve a request | Recorded as a simulation. The process is not touched | The action is carried out |
| You choose an action on a process yourself | Simulation only | Carried out after you confirm it |

**Turn on approval requests**

1. Open **Policies** and choose **Edit** on a policy.
2. Change **Response** to **Propose suspend** or **Propose terminate**, then save.
3. Choose **Observe mode** at the top right to switch to control mode.
4. When the policy finds something new, open **Approvals** and choose **Approve** or **Reject**.

A request is only possible while the process is still running and Periscope knows which process it was. Windows does not report who changed a file, so file policies usually only alert. Requests expire after 15 minutes. Protected Windows processes, Periscope itself and the programs that started it cannot be chosen.

<details>
<summary><b>See all 25 policies</b></summary>

| Category | Policy | Severity | Covers | What it finds |
|---|---|---|---|---|
| PowerShell | **Encoded PowerShell** | 🟡 Medium | Every program | PowerShell started with an encoded command, which hides what it runs. |
| PowerShell | **Download and run in PowerShell** | 🟠 High | Every program | A script is fetched from the network and executed in one step. |
| PowerShell | **Hidden PowerShell window** | 🔵 Low | Every program | PowerShell started with a hidden window. Common in installers, and in malware. |
| Destructive | **System-destroying command** | 🔴 Critical | Every program | A command that can wipe disks, backups or boot settings. |
| Destructive | **Forced delete** | 🟡 Medium, 🔵 Low for other programs | Every program | A recursive forced delete, or a command that discards version-control work. |
| Execution | **System tool used to fetch code** | 🟠 High | Every program | A trusted Windows tool was used in a way that downloads or runs remote code. |
| Execution | **Office app started a shell** | 🟠 High | Every program | A document or mail application started a scripting engine. |
| Privilege | **Program with administrator rights** | 🟠 High, 🔵 Low for other programs | Every program | A program started with administrator rights. Windows does not always let Periscope see this. |
| Secrets | **Secret in a command** | 🟡 Medium | Every program | A command line contained something that looks like a credential. Periscope stored it masked. |
| Files | **Sensitive file changed** | 🟠 High | Watched folders and your sensitive list | A file on your sensitive list, or one that usually holds secrets, was changed. |
| Files | **Permissions or owner changed** | 🟠 High | Your sensitive list | The owner or access list of a sensitive path is different from its baseline. |
| Files | **Bulk deletion** | 🟠 High | Watched folders | Many files were deleted in a short time. |
| Files | **Mass modification** | 🟡 Medium | Watched folders | Many files were rewritten in a short time. |
| Files | **Mass rename** | 🟠 High | Watched folders | Many files were renamed in a short time, a pattern shared with ransomware. |
| Network | **Denied destination** | 🟠 High | Every program | A process connected to a destination on your deny list. The connection was observed, not blocked. |
| Network | **Unusual network port** | 🔵 Low | Every program | A program connected to a public address on a port outside the expected list. |
| Network | **Inbound connection from the internet** | 🟡 Medium | Every program | A public address connected to a port that is open on this computer. |
| Agents | **Agent repeating itself** | 🟡 Medium | AI agents | An agent made the same tool call many times. |
| Agents | **Runaway tool use** | 🟡 Medium | AI agents | An agent is making tool calls unusually fast. |
| Agents | **Repeated tool failures** | 🔵 Low | AI agents | Several tool calls in one session failed close together. |
| Stability | **Restart loop** | 🔵 Low | Every program | A program keeps ending with an error and starting again, or many of its commands fail close together. |
| Stability | **Process crashed** | 🔵 Low | Every program | A process ended with a Windows fault code. |
| Resources | **Sustained high CPU** | 🔵 Low | Every program | One process has used a large share of the whole CPU for a while. |
| Resources | **Memory almost full** | 🟡 Medium | Whole computer | System memory use is close to the limit. |
| Resources | **Unusual resource use** | 🔵 Low | Every program | A process is far outside its own learned baseline. |

The **Denied destination** policy finds nothing until you add addresses to its deny list. Policies you have edited keep your version when Periscope is updated.

</details>

### Explain what happened

- **Execution graph:** follow the chain from agent to session, tool call, process, file and network address.
- **Session summaries:** a short description of what each agent did, written by fixed rules.
- **Normal behaviour:** learns the usual CPU and memory use of each program and shows what stands out.
- **Honest confidence:** every link is marked confirmed, strongly inferred, suspected or unknown.

![Execution graph linking a Claude Code session to its tool calls, processes, files and network addresses](docs/images/graph.png)

*Execution graph: what one Claude Code session did, step by step.*

### Stay in control

Periscope starts in **observe mode** and cannot affect other programs. In **control mode** you can suspend, resume or terminate a process. When you choose the action yourself, confirming it is the approval. When a policy suggests it, the request waits on the **Approvals** screen. Every action is written to an audit record, and important Windows processes are protected.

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
- The page is locked with a key made on your computer, so other Windows users on the same PC cannot read your activity. The link in the terminal and the icon near the clock include the key. Do not share that link.
- The interface loads nothing from the internet, and Periscope sends no telemetry.
- Prompts, replies, file contents and tool output are not stored. One exception: Periscope keeps the session title that the agent shows, up to 80 characters, and some agents use the start of your first message as the title.
- Recognised passwords, tokens and keys in commands are masked before they are saved. When masking improves, older history is masked again once.
- The history is encrypted on your disk. See **Protect your history** below.
- Deleted history is overwritten in the database file.
- Data is kept in `%LOCALAPPDATA%\AgentPeriscope`. Activity is deleted after 7 days by default. Alerts and the audit record are kept until you delete that folder.

### Protect your history

The database holds your commands, file and folder names, programs, network addresses and user name, so Periscope encrypts it. A copied, uploaded or backed-up file cannot be read without its key.

Encryption is automatic and always on. Your Windows account opens the history, so you do not have to set anything up. History from earlier versions is encrypted at the next start.

#### Access key, password and recovery key

These are three different things:

| | Access key | Password (optional) | Recovery key |
|---|---|---|---|
| **What it is for** | Opens the Periscope page in your browser | Extra lock on the history | Spare key for the history |
| **Where it comes from** | Made automatically. It is the part after `#key=` in the terminal link | You choose it under **System Health** | You make it under **System Health** |
| **When you use it** | Automatically, when you open the link or the icon near the clock | Type the same one in the terminal at every start | Only if you forget the password, or Windows is reinstalled or reset |
| **Do you need to save it?** | No | Remember it | **Yes**, in a password manager or on paper, not only on this computer |
| **Share it?** | Never | Never | Never |

> [!IMPORTANT]
> **Make a recovery key.** It opens the history if you forget the password, or if Windows is reinstalled or your account is reset. If you lose every way in, nobody can open the old history.

- Forgot the password? Type the recovery key instead, then choose a new password.
- With a password, nothing is recorded after a restart until you type it.
- Keep `database.key` together with `periscope.db` if you move or back up the folder. With a recovery key or a password, they also open on another computer.
- Exported JSON and CSV files are not encrypted.
- After encrypting, Periscope overwrites and deletes the old readable file. Old backups you made yourself are not changed, and an SSD can keep traces for a while.

The only internet use is checking GitHub for a new version at each start, and downloading Periscope, uv, Python and Python packages when needed.

---

## Current limitations

**What it cannot see**

- Processes that start and end within about half a second can be missed.
- Windows does not report which program changed a file. The change is linked to an agent only when a tool call named that file. Otherwise it is shown as unknown.
- Website names appear only if Windows allows reading its DNS cache, which can need administrator rights. Otherwise you see IP addresses.
- UDP traffic, data volume per connection and the contents of encrypted traffic are not available.
- Command lines, exit codes and administrator rights of some Windows and administrator processes cannot be read, so the administrator rights policy can miss programs.
- Agents that run only as a VS Code extension, such as Cline or Roo Code, share the VS Code process. Their programs, files and connections are recorded, but not as an agent.
- Copilot Chat in earlier VS Code versions does not name its process, so its tool calls are not linked to one.

**What it cannot do**

- It does not block network connections or protect files. It detects and alerts.
- It does not detect data leaks. It can warn about a credential in a command and show where a program connected, but not what was sent.
- Detection uses fixed rules, so new or disguised attacks can be missed and harmless commands can raise alerts. An alert is a reason to look, not proof.
- Masking recognises common secret formats. An unusual one may be stored in the local command history.
- It is not a replacement for antivirus software.
- It cannot protect itself from harmful software that already runs under your own Windows account, or from an administrator. Both can read its files.
- It runs only while it is open. It is not a background Windows service, and gaps are marked in the record.
- It watches one computer. There is no central view of several.
- It runs on Windows only.

---

## Timeline and future scope

The dates are targets, not promises, and may change.

| When | Stage | Scope | Status |
|---|---|---|---|
| December 2026 | **Windows version** | Monitoring, agent tracking, detection, execution graph, approved process control, dark and light interface | **Available now** |
| January 2027, week 1 | **Deeper Windows visibility** | Catch very short processes, better file attribution and website names, run in the background, installer | Planned |
| January 2027, week 2 | **Linux support** | The same monitoring and interface on common Linux distributions | Planned |
| January 2027, week 3 | **macOS support** | The same monitoring and interface on Mac | Planned |
| January 2027, week 4 | **Local AI decision model** | Finds advanced security issues and possible data leaks that fixed rules miss | Planned |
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
processes, files,             Claude Code, Codex, Copilot,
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
| Storage | SQLite, encrypted with SQLCipher |
| Interface | HTML, CSS and JavaScript in your browser |

### Project structure

```text
Agent-Periscope/
├── apps/
│   ├── backend/             # Local server, storage and command line
│   └── desktop/             # Interface, one file per screen
├── native/
│   ├── system_api/          # Windows system functions
│   ├── notifications/       # Windows notifications and the icon near the clock
│   ├── collectors/          # Process, filesystem, network, resources
│   └── control_broker/      # Approved process actions
├── engine/
│   ├── event_normalizer/    # Masks secrets
│   ├── process_tracker/     # Running processes
│   ├── correlation/         # Links sessions, tool calls, processes and files
│   ├── execution_graph/
│   ├── policy_engine/       # Policies and detection
│   └── analytics/           # Session summaries
├── integrations/            # Claude Code, Codex, Copilot, other agents, OpenTelemetry, agent SDK
├── shared/                  # Event formats and settings
├── tests/                   # Unit, integration and browser tests
├── docs/images/             # Pictures in this README
├── launcher.py              # Starts, updates and stops Periscope
├── start.cmd                # Installs uv if missing, then starts Periscope
└── LICENSE                  # Apache License 2.0
```

---

## License

Copyright 2026 BasileaRuban

Agent Periscope is open source under the [Apache License 2.0](LICENSE). You may use, change and share it, also commercially, if you keep the license and copyright notices and mark the files you changed. It comes without any warranty. The packages it uses have their own licenses.
