"""
tests/test_agent_timeout.py - Tests for Issue #10 (configurable agent task timeouts).
"""

import asyncio
import logging
import time
from typing import Any
from unittest.mock import MagicMock

import pytest

from agents.react_agent import AutonomousReActAgent
from core.types import AgentConfig, AgentState, ToolExecutionResult
from storage.repository import ConversationRepository
from storage.sqlite_db import SQLiteDatabase
from tools.base import ToolStrategy
from tools.registry import ToolRegistry


def test_agent_config_validation():
    cfg = AgentConfig(max_runtime_seconds=120.0, max_steps=4)
    assert cfg.max_runtime_seconds == 120.0
    assert cfg.max_steps == 4
    with pytest.raises(ValueError):
        AgentConfig(max_runtime_seconds=0)
    with pytest.raises(ValueError):
        AgentConfig(max_steps=0)


def test_react_agent_stops_before_fallback_when_deadline_exceeded(tmp_path, caplog):
    db = SQLiteDatabase(db_path=str(tmp_path / "agent_timeout.db"))
    agent = AutonomousReActAgent(config=AgentConfig(max_runtime_seconds=0.05))
    agent._convo_repo = ConversationRepository(db=db)
    agent._log_repo._db = db

    def slow_model_run(_query):
        time.sleep(0.12)
        return {"reasoning": "slow", "confidence": 0.9, "results": ["Error: camera failed"]}

    agent._llm_agent = MagicMock()
    agent._llm_agent.run.side_effect = slow_model_run

    with caplog.at_level(logging.WARNING, logger="VoidAdvancedCore.ReActAgent"):
        resp = agent.run("take photo", session_id="sess_timeout")

    assert resp.status == "timeout"
    assert resp.termination_reason == "deadline_exceeded"
    assert any(s.status == AgentState.TIMEOUT for s in resp.steps)
    # State preserved in SQLite
    history = agent._convo_repo.get_recent_history("sess_timeout")
    assert len(history) == 2
    assert "agent_timeout" in caplog.text
    db.close()


def test_react_agent_propagates_remaining_timeout_to_tool():
    seen_timeouts = []

    class TimedTool(ToolStrategy):
        def __init__(self):
            super().__init__(name="get_battery_status", description="Mock timed battery")

        def execute(self, timeout: int = 999, **_kwargs: Any) -> ToolExecutionResult:
            seen_timeouts.append(timeout)
            return ToolExecutionResult(success=True, output={"percentage": 80}, error=None, duration_ms=0)

    registry = ToolRegistry()
    registry.register(TimedTool())
    agent = AutonomousReActAgent(tool_registry=registry, config=AgentConfig(max_runtime_seconds=7.0))
    agent._llm_agent = None

    resp = agent.run("check battery", session_id="sess_prop")
    assert resp.status == "success"
    assert seen_timeouts and 1 <= seen_timeouts[0] <= 7


def test_react_agent_async_timeout():
    agent = AutonomousReActAgent(config=AgentConfig(max_runtime_seconds=0.1))

    def hang(_query):
        time.sleep(1.5)
        return {"reasoning": "done", "confidence": 1.0, "results": ["ok"]}

    agent._llm_agent = MagicMock()
    agent._llm_agent.run.side_effect = hang

    resp = asyncio.run(agent.run_async("slow task", session_id="sess_async", max_runtime_seconds=0.1))
    assert resp.status == "timeout"
    assert resp.termination_reason == "deadline_exceeded"
