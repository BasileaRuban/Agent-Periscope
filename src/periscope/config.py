"""Paths and user-editable settings."""
from __future__ import annotations

import os
import winreg
from pathlib import Path

HOME = Path.home()


def data_dir() -> Path:
    override = os.environ.get("PERISCOPE_HOME")
    base = Path(override) if override else Path(os.environ.get("LOCALAPPDATA", HOME)) / "AgentPeriscope"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _shell_folder(name: str, fallback: str) -> str:
    """Resolve Documents/Desktop even when OneDrive has redirected them."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as key:
            return os.path.expandvars(winreg.QueryValueEx(key, name)[0])
    except OSError:
        return str(HOME / fallback)


def default_settings() -> dict:
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    appdata = os.environ.get("APPDATA", str(HOME))
    watch = [
        _shell_folder("Personal", "Documents"),
        _shell_folder("Desktop", "Desktop"),
        _shell_folder("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
    ]
    return {
        "mode": "observe",
        "process_interval": 0.4,
        "network_interval": 2.0,
        "resource_interval": 2.0,
        "retention_days": 7,
        "capture_arguments": True,
        "auto_watch_agents": True,
        "watch_paths": watch,
        "sensitive_paths": [
            str(HOME / ".ssh"),
            str(HOME / ".aws"),
            str(HOME / ".azure"),
            str(HOME / ".kube"),
            str(HOME / ".gitconfig"),
            str(HOME / ".claude" / "settings.json"),
            str(HOME / ".codex" / "config.toml"),
            str(Path(windir) / "System32" / "drivers" / "etc" / "hosts"),
            str(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
        ],
        "exclude_names": [
            ".git", "node_modules", "__pycache__", ".venv", "venv", ".next", ".cache",
            ".pytest_cache", ".mypy_cache", ".ruff_cache", "target", ".turbo",
        ],
        "custom_agents": [],
    }


LIMITS = {
    "process_interval": (0.2, 10.0),
    "network_interval": (1.0, 60.0),
    "resource_interval": (1.0, 60.0),
    "retention_days": (1, 365),
}


def validate_settings(patch: dict, current: dict) -> dict:
    """Return current settings with a validated patch applied; raise ValueError otherwise."""
    out = dict(current)
    for key, value in patch.items():
        if key not in current:
            raise ValueError(f"Unknown setting: {key}")
        if key == "mode":
            if value not in ("observe", "control"):
                raise ValueError("Mode must be observe or control")
        elif key in LIMITS:
            lo, hi = LIMITS[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not lo <= value <= hi:
                raise ValueError(f"{key} must be between {lo} and {hi}")
        elif isinstance(current[key], bool):
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be true or false")
        elif isinstance(current[key], list):
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise ValueError(f"{key} must be a list of text entries")
            value = [v.strip() for v in value]
        out[key] = value
    return out
