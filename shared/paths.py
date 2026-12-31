"""Where Periscope keeps its data. Standard library only, because the SDK uses it too."""
from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    override = os.environ.get("PERISCOPE_HOME")
    base = Path(override) if override else Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AgentPeriscope"
    base.mkdir(parents=True, exist_ok=True)
    return base


def norm(path: str) -> str:
    """A form in which two spellings of the same path are equal."""
    return os.path.normcase(os.path.normpath(path))
