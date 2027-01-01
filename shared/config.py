"""User-editable settings."""
from __future__ import annotations

from pathlib import Path

from native import system_api

HOME = Path.home()


def default_settings() -> dict:
    return {
        "mode": "observe",
        "process_interval": system_api.PROCESS_INTERVAL,
        "network_interval": 2.0,
        "resource_interval": 2.0,
        "retention_days": 7,
        "capture_arguments": True,
        "notifications": True,
        "auto_watch_agents": True,
        "watch_paths": system_api.user_folders(),
        "sensitive_paths": [
            *(str(HOME / p) for p in (".ssh", ".aws", ".azure", ".kube", ".gitconfig")),
            str(HOME / ".claude" / "settings.json"),
            str(HOME / ".codex" / "config.toml"),
            *system_api.sensitive_paths(),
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
