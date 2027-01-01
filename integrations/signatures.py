"""Agent identification from process evidence. Each match keeps the evidence that produced it."""
from __future__ import annotations

import re

# id, name, executable name pattern, required path/command-line pattern (or None), confidence
SIGNATURES = [
    ("claude-code", "Claude Code", r"^claude\.exe$", r"claude-code|[\\/]\.local[\\/]|[\\/]\.claude[\\/]|native-binary", "strong"),
    ("claude-code", "Claude Code", r"^(node|bun)\.exe$", r"@anthropic-ai[\\/]claude-code", "strong"),
    ("claude-desktop", "Claude Desktop", r"^claude\.exe$", r"WindowsApps\\Claude|AnthropicClaude", "strong"),
    ("codex", "Codex", r"^codex(-[\w-]+)?\.exe$", None, "strong"),
    ("codex", "Codex", r"^node\.exe$", r"@openai[\\/]codex", "strong"),
    ("gemini-cli", "Gemini CLI", r"^(node|bun)\.exe$", r"@google[\\/]gemini-cli|[\\/]gemini(\.js)?(\s|\"|$)", "strong"),
    ("openclaw", "OpenClaw", r"^(node|bun|openclaw)\.exe$", r"openclaw", "strong"),
    ("copilot", "GitHub Copilot", r"^(node|copilot|copilot-runtime)\.exe$", r"@github[\\/]copilot|copilot(-runtime)?\.exe", "strong"),
    ("opencode", "opencode", r"^opencode\.exe$", None, "strong"),
    ("goose", "Goose", r"^goosed?\.exe$", None, "suspected"),
    ("aider", "Aider", r"^(aider|python[\w.]*)\.exe$", r"(^|[\\/\s])aider(\.exe)?(\s|\"|$)|-m aider", "strong"),
    ("cursor-agent", "Cursor Agent", r"^(node|cursor-agent)\.exe$", r"cursor-agent", "strong"),
    ("crewai", "CrewAI", r"^(crewai|python[\w.]*)\.exe$", r"crewai", "suspected"),
    ("langchain", "LangChain", r"^(langgraph|python[\w.]*)\.exe$", r"langchain|langgraph", "suspected"),
    ("qwen-code", "Qwen Code", r"^(node|bun|qwen)\.exe$", r"@qwen-code[\\/]|qwen\.exe", "strong"),
    ("cline", "Cline CLI", r"^(node|cline)\.exe$", r"node_modules[\\/]cline[\\/]|cline\.exe", "strong"),
    ("kilo-code", "Kilo Code CLI", r"^(node|kilo|kilocode)\.exe$", r"@kilocode[\\/]cli|kilo(code)?\.exe", "strong"),
    ("continue", "Continue CLI", r"^node\.exe$", r"@continuedev[\\/]cli", "strong"),
    ("amp", "Amp", r"^(node|bun|amp)\.exe$", r"@sourcegraph[\\/]amp", "strong"),
    ("auggie", "Auggie", r"^node\.exe$", r"@augmentcode[\\/]auggie", "strong"),
    ("droid", "Factory Droid", r"^droid\.exe$", None, "suspected"),
    ("crush", "Crush", r"^crush\.exe$", None, "suspected"),
    ("openhands", "OpenHands", r"^(openhands|python[\w.]*)\.exe$", r"openhands", "suspected"),
    ("docker-agent", "Docker Agent", r"^(docker-agent|cagent)\.exe$", None, "strong"),
    ("cursor", "Cursor", r"^cursor\.exe$", None, "suspected"),
    ("windsurf", "Windsurf", r"^windsurf\.exe$", None, "suspected"),
    ("antigravity", "Antigravity", r"^antigravity\.exe$", None, "suspected"),
    ("kiro", "Kiro", r"^kiro(-cli)?\.exe$", None, "suspected"),
    ("trae", "Trae", r"^trae\.exe$", None, "suspected"),
]
# You and the agent share the terminal in these editors, so Periscope cannot tell who typed a command.
EDITORS = {"cursor", "windsurf", "antigravity", "kiro", "trae"}
_COMPILED = [(i, n, re.compile(e, re.I), re.compile(p, re.I) if p else None, c) for i, n, e, p, c in SIGNATURES]

KINDS = {
    "shell": {"powershell", "pwsh", "cmd", "bash", "sh", "wsl", "zsh", "nu"},
    "runtime": {"python", "pythonw", "py", "node", "bun", "deno", "ruby", "perl", "java", "javaw", "dotnet", "uv", "uvx",
                "wscript", "cscript", "mshta"},
    "system": {"system", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm", "fontdrvhost",
               "memory compression", "secure system", "system idle process"},
}


def process_kind(name: str) -> str:
    low = name.lower().removesuffix(".exe")
    for kind, names in KINDS.items():
        if low in names:
            return kind
    return "runtime" if re.match(r"python[\d.]+$", low) else "app"


def identify(name: str, exe: str | None, cmdline: str | None, custom: list[str] = ()) -> dict | None:
    text = f"{exe or ''} {cmdline or ''}"
    for entry in custom:
        # "Display name = text to look for"
        label, _, needle = entry.partition("=")
        label, needle = label.strip(), needle.strip()
        if label and needle and needle.lower() in f"{name} {text}".lower():
            return {"id": re.sub(r"\W+", "-", label.lower()).strip("-") or "custom", "name": label, "confidence": "strong",
                    "evidence": f"Matches your custom agent rule “{needle}”"}
    for aid, label, exe_re, text_re, conf in _COMPILED:
        if not exe_re.search(name):
            continue
        if text_re is None:
            return {"id": aid, "name": label, "confidence": conf, "evidence": f"Executable is named {name}"
                    + (". A command in its terminal can come from you or from its agent" if aid in EDITORS else "")}
        m = text_re.search(text)
        if m:
            return {"id": aid, "name": label, "confidence": conf,
                    "evidence": f"{name} with “{m[0].strip()}” in its path or arguments"}
    return None
