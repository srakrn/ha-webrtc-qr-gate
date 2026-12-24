from __future__ import annotations

import os
from pathlib import Path

import pytest

from schimudtaccess.action_config import (
    ActionConfigurationError,
    ActionRegistry,
    parse_action_configuration,
)
from schimudtaccess.credentials import DenialReason

VALID = """
version = 1

[actions.open]
kind = "ha_automation"
automation = "automation.open_carport"

[actions.announce]
kind = "ha_automation"
automation = "automation.announce_visitor"

[action_sets.entry]
cooldown_seconds = 30
actions = ["announce", "open"]

[action_sets.unmatched]
cooldown_seconds = 60
actions = ["announce"]

[failures]
unknown_credential = "unmatched"
expired = "unmatched"
"""


def test_parses_actions_sets_and_failure_bindings() -> None:
    configuration = parse_action_configuration(VALID)

    plan = configuration.plan_for("entry")
    assert plan is not None
    assert plan.cooldown_seconds == 30.0
    assert [action.automation for action in plan.actions] == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]
    failure = configuration.failure_plan(DenialReason.UNKNOWN_CREDENTIAL)
    assert failure is not None
    assert failure.name == "unmatched"
    assert failure.cooldown_seconds == 60.0
    assert configuration.failure_plan(DenialReason.ENGINE_UNAVAILABLE) is None


BASE = 'version = 1\n[actions.a]\nkind = "ha_automation"\nautomation = "automation.ok"\n'


def action_set_extra(extra: str) -> str:
    return BASE + '[action_sets.s]\ncooldown_seconds = 10\nactions = ["a"]\n' + extra


@pytest.mark.parametrize(
    "document",
    [
        "",
        "version = 2",
        "version = 1\nextra = true",
        'version = 1\n[actions.a]\nkind = "shell"\nautomation = "automation.a"',
        BASE + '[actions.b]\nkind = "ha_automation"\nautomation = "light.kitchen"',
        BASE + '[actions.b]\nkind = "ha_automation"\nautomation = "automation."',
        BASE.replace("[actions.a]", "[actions.b]")
        + '[action_sets.s]\ncooldown_seconds = 0\nactions = ["b"]',
        BASE + "[action_sets.s]\ncooldown_seconds = 10\nactions = []",
        BASE + '[action_sets.s]\ncooldown_seconds = 10\nactions = ["a", "a"]',
        BASE + '[action_sets.s]\ncooldown_seconds = 10\nactions = ["missing"]',
        action_set_extra('[failures]\nengine_unavailable = "s"'),
        action_set_extra('[failures]\nunknown_credential = "missing"'),
    ],
)
def test_rejects_invalid_configuration(document: str) -> None:
    with pytest.raises(ActionConfigurationError):
        parse_action_configuration(document)


def test_registry_reloads_valid_file_and_keeps_last_valid_on_error(tmp_path: Path) -> None:
    path = tmp_path / "actions.toml"
    path.write_text(VALID, encoding="utf-8")
    registry = ActionRegistry(path)
    assert registry.configuration.plan_for("entry") is not None
    assert registry.load_error is None

    path.write_text("version = 1\n[actions.broken]\n", encoding="utf-8")
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 1_000_000))
    assert registry.configuration.plan_for("entry") is not None
    assert registry.load_error is not None

    replacement = """
version = 1
[actions.replaced]
kind = "ha_automation"
automation = "automation.replaced"
[action_sets.replacement]
cooldown_seconds = 5
actions = ["replaced"]
"""
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 2_000_000))
    path.write_text(replacement, encoding="utf-8")
    assert registry.configuration.plan_for("replacement") is not None
    assert registry.configuration.plan_for("entry") is None
    assert registry.load_error is None
