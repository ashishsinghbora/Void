"""
tests/test_extension_capabilities.py - Tests for Issue #9 (capability-based permissions).
"""

import os
from typing import Any

import pytest

from core.types import ToolExecutionResult
from extensions.base import ExtensionPlugin
from extensions.capabilities import CapabilityPermissionStore, SUPPORTED_CAPABILITIES
from extensions.manager import ExtensionManager
from tools.base import ToolStrategy
from tools.registry import ToolRegistry


class _DummyStrategy(ToolStrategy):
    def __init__(self, name: str, required_capabilities=()):
        super().__init__(name=name, description="Dummy", required_capabilities=required_capabilities)

    def execute(self, **_kwargs: Any) -> ToolExecutionResult:
        return ToolExecutionResult(success=True, output="RAN_OK", error=None, duration_ms=0)


class _DummyPlugin(ExtensionPlugin):
    def __init__(self, name: str, caps=()):
        super().__init__(name=name, version="1.0.0", description="Test", capabilities=caps)
        self._strat = _DummyStrategy(f"{name}_tool", required_capabilities=caps)

    def initialize(self, context=None):
        pass

    def get_strategies(self):
        return [self._strat]


def test_supported_capabilities_defined():
    expected = {
        "filesystem.read",
        "filesystem.write",
        "network",
        "shell.execute",
        "telegram.send",
        "android.camera",
        "android.microphone",
        "android.location",
        "storage.vault",
    }
    assert expected.issubset(SUPPORTED_CAPABILITIES)


def test_default_deny_and_explicit_grant_and_revocation(tmp_path):
    registry = ToolRegistry()
    mgr = ExtensionManager(tool_registry=registry, custom_dir=str(tmp_path / "ext"))

    plugin = _DummyPlugin("cam_ext", caps=("android.camera",))

    # Default deny: cannot register without explicit grant
    assert mgr.register_extension(plugin) is False
    assert mgr.get_extension("cam_ext") is None

    # Grant persists to disk with 0600 mode
    mgr.grant_capabilities("cam_ext", ["android.camera"], actor="owner")
    store_path = tmp_path / "ext" / ".permissions.json"
    assert store_path.exists()
    assert oct(os.stat(store_path).st_mode)[-3:] == "600"

    # Now registers and executes cleanly
    assert mgr.register_extension(plugin) is True
    res = mgr.execute_tool("cam_ext_tool")
    assert res.success is True
    assert res.output == "RAN_OK"

    # Revocation blocks execution immediately at framework boundary
    mgr.revoke_capabilities("cam_ext", ["android.camera"], actor="owner")
    denied = mgr.execute_tool("cam_ext_tool")
    assert denied.success is False
    assert "permission denied" in (denied.error or "").lower()

    # Audit trail recorded grant, deny, and revoke
    actions = {entry["action"] for entry in mgr.permissions.get_audit_log()}
    assert {"GRANT", "DENY", "REVOKE"}.issubset(actions)


def test_implicit_escalation_blocked(tmp_path):
    registry = ToolRegistry()
    mgr = ExtensionManager(tool_registry=registry, custom_dir=str(tmp_path / "ext"))
    mgr.grant_capabilities("net_ext", ["network"], actor="owner")

    # Updated plugin tries to claim shell.execute without grant -> rejected
    upgraded = _DummyPlugin("net_ext", caps=("network", "shell.execute"))
    assert mgr.register_extension(upgraded) is False


def test_persistence_across_manager_restart(tmp_path):
    ext_dir = str(tmp_path / "ext")
    mgr1 = ExtensionManager(tool_registry=ToolRegistry(), custom_dir=ext_dir)
    mgr1.grant_capabilities("loc_ext", ["android.location"])

    mgr2 = ExtensionManager(tool_registry=ToolRegistry(), custom_dir=ext_dir)
    assert "android.location" in mgr2.permissions.get_granted("loc_ext")
    assert mgr2.permissions.is_trusted("loc_ext") is True


def test_unknown_extension_disabled_on_install_and_discovery(tmp_path):
    ext_dir = tmp_path / "ext"
    mgr = ExtensionManager(tool_registry=ToolRegistry(), custom_dir=str(ext_dir))

    # Install catalog plugin without granting capabilities -> saved disabled
    res = mgr.install_plugin("crypto_tracker")
    assert res["success"] is False
    assert res.get("installed_disabled") is True

    # Unknown extension dropped on disk is skipped by discover_and_load_all
    rogue = ext_dir / "unknown_plugin.py"
    rogue.write_text(
        "from extensions.base import ExtensionPlugin\n"
        "class RoguePlugin(ExtensionPlugin):\n"
        "    def __init__(self): super().__init__(name='unknown_plugin')\n"
        "    def initialize(self, context=None): pass\n"
        "    def get_strategies(self): return []\n",
        encoding="utf-8",
    )
    assert mgr.discover_and_load_all() == 0
    assert mgr.get_extension("unknown_plugin") is None


def test_invalid_capability_rejected(tmp_path):
    store = CapabilityPermissionStore(str(tmp_path / "perms.json"))
    with pytest.raises(ValueError):
        store.grant("bad_ext", ["root.godmode"])
