# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Starts or stops Agent Periscope: uv run launcher.py start | stop. Windows only.

Works from a link as well as from the project folder. From a link it runs the newest version on GitHub, and the last
version used when GitHub cannot be reached.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen

REPOSITORY = "BasileaRuban/Agent-Periscope"
API = f"https://api.github.com/repos/{REPOSITORY}/commits/main"
ARCHIVE = f"https://github.com/{REPOSITORY}/archive"
COMMIT = re.compile(r"[0-9a-f]{40}")
BANNER = r"""
   ___  ___ ___ ___ ___  ___ ___  ___ ___
  | _ \| __| _ \_ _/ __|/ __/ _ \| _ \ __|
  |  _/| _||   /| |\__ \ (_| (_) |  _/ _|
  |_|  |___|_|_\___|___/\___\___/|_| |___|

  See what AI agents really do on your computer
"""


def latest_commit() -> str:
    with urlopen(Request(API, headers={"User-Agent": "Agent-Periscope-launcher"}), timeout=15) as response:
        commit = json.load(response)["sha"]
    if not COMMIT.fullmatch(commit):
        raise ValueError("unexpected answer from GitHub")
    return commit


def choose_version(action: str) -> str:
    home = Path(os.environ.get("PERISCOPE_HOME") or Path(os.environ["LOCALAPPDATA"]) / "AgentPeriscope")
    record = home / "version.txt"
    saved = record.read_text("utf-8").strip() if record.exists() else ""
    saved = saved if COMMIT.fullmatch(saved) else ""
    if action == "stop" and saved:
        return saved
    print("  Checking for updates...", flush=True)
    try:
        commit = latest_commit()
    except (OSError, ValueError, KeyError) as error:
        if not saved:
            sys.exit(f"  Could not download Agent Periscope from GitHub ({error}). Check your internet connection and try again.")
        print(f"  GitHub could not be reached ({error}). Using the version already on this computer.", flush=True)
        return saved
    if commit != saved:
        print("  Downloading the newest version. The first time can take a minute.", flush=True)
        home.mkdir(parents=True, exist_ok=True)
        record.write_text(commit, "utf-8")
    return commit


def main() -> int:
    arguments = sys.argv[1:] or ["start"]
    if arguments[0] not in ("start", "stop"):
        sys.exit("Use: uv run launcher.py start | stop")
    if sys.platform != "win32":
        sys.exit("Agent Periscope runs on Windows only.")
    uv = os.environ.get("UV") or shutil.which("uv")
    if not uv:
        sys.exit("uv was not found. Start this file with: uv run launcher.py start")
    print(BANNER, flush=True)
    here = Path(__file__).resolve().parent
    if (here / "pyproject.toml").is_file() and (here / "apps" / "backend").is_dir():
        command = [uv, "run", "--project", str(here), *(["--no-sync"] if arguments[0] == "stop" else []), "periscope"]
    else:
        command = [uv, "tool", "run", "--from", f"{ARCHIVE}/{choose_version(arguments[0])}.zip", "periscope"]
    environment = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    process = subprocess.Popen([*command, *arguments], env=environment)
    while True:
        try:
            return process.wait()
        except KeyboardInterrupt:  # Periscope receives Ctrl+C too. Wait while it closes its database.
            continue


if __name__ == "__main__":
    raise SystemExit(main())
