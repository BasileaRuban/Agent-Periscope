"""Connects the collectors and integrations to the engine."""
from __future__ import annotations

from integrations.claude_code.adapter import ClaudeAdapter
from integrations.codex.adapter import CodexAdapter
from integrations.copilot.adapter import CopilotAdapter
from integrations.process_activity.adapter import ProcessActivityAdapter
from native.collectors.filesystem.collector import FileCollector
from native.collectors.network.collector import NetworkCollector
from native.collectors.process.collector import ProcessCollector
from native.collectors.resources.collector import ResourceCollector


def start_collectors(engine) -> None:
    def every(setting):
        return lambda: engine.settings[setting]

    engine.file_collector = FileCollector(engine)
    engine.run_collector("process", ProcessCollector(engine).tick, every("process_interval"))
    engine.run_collector("resource", ResourceCollector(engine).tick, every("resource_interval"))
    engine.run_collector("network", NetworkCollector(engine).tick, every("network_interval"))
    engine.run_collector("filesystem", engine.file_collector.tick, lambda: 5)
    engine.run_collector("claude-code", ClaudeAdapter(engine).tick, lambda: 1.5)
    engine.run_collector("codex", CodexAdapter(engine).tick, lambda: 2)
    engine.run_collector("copilot", CopilotAdapter(engine).tick, lambda: 2)
    engine.run_collector("process-activity", ProcessActivityAdapter(engine).tick, lambda: 2)
