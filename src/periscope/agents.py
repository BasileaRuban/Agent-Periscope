"""Agent identification from process evidence. Each match keeps the evidence that produced it."""
from __future__ import annotations

import re

# id, name, executable name pattern, required path/command-line pattern (or None), confidence
SIGNATURES = [
    ("claude-code", "Claude Code", r"^claude\.exe$", r"claude-code|\\\.local\\|\\\.claude\\|native-binary", "strong"),
    ("claude-code", "Claude Code", r"^(node|bun)\.exe$", r"@anthropic-ai[\\/]claude-code", "strong"),
    ("claude-desktop", "Claude Desktop", r"^claude\.exe$", r"WindowsApps\\Claude|AnthropicClaude", "strong"),
    ("codex", "Codex", r"^codex(-[\w-]+)?\.exe$", None, "strong"),
    ("codex", "Codex", r"^node\.exe$", r"@openai[\\/]codex", "strong"),
    ("gemini-cli", "Gemini CLI", r"^(node|bun)\.exe$", r"@google[\\/]gemini-cli|[\\/]gemini(\.js)?(\s|\"|$)", "strong"),
    ("openclaw", "OpenClaw", r"^(node|bun|openclaw)\.exe$", r"openclaw", "strong"),
    ("copilot-cli", "Copilot CLI", r"^(node|copilot)\.exe$", r"@github[\\/]copilot|copilot\.exe", "strong"),
    ("opencode", "opencode", r"^opencode\.exe$", None, "strong"),
    ("goose", "Goose", r"^goosed?\.exe$", None, "suspected"),
    ("aider", "Aider", r"^(aider|python[\w.]*)\.exe$", r"(^|[\\/\s])aider(\.exe)?(\s|\"|$)|-m aider", "strong"),
    ("cursor-agent", "Cursor Agent", r"^(node|cursor-agent)\.exe$", r"cursor-agent", "strong"),
    ("crewai", "CrewAI", r"^(crewai|python[\w.]*)\.exe$", r"crewai", "suspected"),
    ("langchain", "LangChain", r"^(langgraph|python[\w.]*)\.exe$", r"langchain|langgraph", "suspected"),
]
_COMPILED = [(i, n, re.compile(e, re.I), re.compile(p, re.I) if p else None, c) for i, n, e, p, c in SIGNATURES]

KINDS = {
    "shell": {"powershell.exe", "pwsh.exe", "cmd.exe", "bash.exe", "sh.exe", "wsl.exe", "zsh.exe", "nu.exe"},
    "runtime": {"python.exe", "pythonw.exe", "py.exe", "node.exe", "bun.exe", "deno.exe", "ruby.exe", "perl.exe",
                "java.exe", "javaw.exe", "dotnet.exe", "uv.exe", "uvx.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
    "system": {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
               "svchost.exe", "dwm.exe", "fontdrvhost.exe", "memory compression", "secure system", "system idle process"},
}


def process_kind(name: str) -> str:
    low = name.lower()
    for kind, names in KINDS.items():
        if low in names:
            return kind
    if re.match(r"python[\d.]+\.exe$", low):
        return "runtime"
    return "app"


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
            return {"id": aid, "name": label, "confidence": conf, "evidence": f"Executable is named {name}"}
        m = text_re.search(text)
        if m:
            return {"id": aid, "name": label, "confidence": conf,
                    "evidence": f"{name} with “{m[0].strip()}” in its path or arguments"}
    return None
