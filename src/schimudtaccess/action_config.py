"""Server-side action declarations loaded from a trusted TOML file.

Credentials never carry action definitions. They reference a named action set,
and the server resolves that name against this configuration after validating
the credential. The file can be reloaded while the service is running; an
invalid edit leaves the last valid configuration active.
"""

from __future__ import annotations

import logging
import re
import threading
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from schimudtaccess.credentials.models import DenialReason

logger = logging.getLogger(__name__)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_AUTOMATION_RE = re.compile(r"^automation\.[a-z0-9_]{1,128}$")

# System failures are never routed to user automations. A failed lookup or an
# unavailable database must fail closed without letting configuration turn it
# into an arbitrary side effect.
FAILURE_REASONS = frozenset(
    {
        DenialReason.UNKNOWN_CREDENTIAL,
        DenialReason.REVOKED,
        DenialReason.NOT_YET_VALID,
        DenialReason.EXPIRED,
        DenialReason.USAGE_LIMIT_REACHED,
        DenialReason.ACCESS_POINT_NOT_PERMITTED,
        DenialReason.OUTSIDE_SCHEDULE,
        DenialReason.ACTION_SET_UNAVAILABLE,
    }
)


class ActionConfigurationError(ValueError):
    """Raised when the action configuration is invalid."""


@dataclass(frozen=True, slots=True)
class AutomationAction:
    """A trigger for one Home Assistant automation entity."""

    id: str
    automation: str
    kind: str = "ha_automation"


Action = AutomationAction


@dataclass(frozen=True, slots=True)
class ActionPlan:
    """An immutable action set resolved before a scan claims dispatch."""

    name: str
    cooldown_seconds: float
    actions: tuple[Action, ...]


@dataclass(frozen=True, slots=True)
class ActionConfiguration:
    actions: Mapping[str, Action]
    action_sets: Mapping[str, ActionPlan]
    failures: Mapping[DenialReason, ActionPlan]

    def plan_for(self, action_set: str | None) -> ActionPlan | None:
        if action_set is None:
            return None
        return self.action_sets.get(action_set)

    def failure_plan(self, reason: DenialReason | None) -> ActionPlan | None:
        if reason is None:
            return None
        return self.failures.get(reason)


EMPTY_CONFIGURATION = ActionConfiguration(
    actions=MappingProxyType({}),
    action_sets=MappingProxyType({}),
    failures=MappingProxyType({}),
)


def _mapping(raw: Mapping[str, Any], key: str, *, required: bool = True) -> Mapping[str, Any]:
    value = raw.get(key)
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise ActionConfigurationError(f"{key!r} must be a table")
    if not all(isinstance(name, str) for name in value):
        raise ActionConfigurationError(f"{key!r} keys must be strings")
    return value


def _identifier(value: object, context: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise ActionConfigurationError(f"{context} must be 1-64 letters, digits, '.', '_' or '-'")
    return value


def _parse_action(action_id: str, raw: object) -> Action:
    if not isinstance(raw, Mapping):
        raise ActionConfigurationError(f"action {action_id!r} must be a table")
    kind = raw.get("kind")
    if kind != "ha_automation":
        raise ActionConfigurationError(f"action {action_id!r} kind must be 'ha_automation'")
    automation = raw.get("automation")
    if not isinstance(automation, str) or _AUTOMATION_RE.fullmatch(automation) is None:
        raise ActionConfigurationError(
            f"action {action_id!r} automation must look like 'automation.<name>'"
        )
    return AutomationAction(id=action_id, automation=automation)


def _parse_plan(
    name: str,
    raw: object,
    actions: Mapping[str, Action],
) -> ActionPlan:
    if not isinstance(raw, Mapping):
        raise ActionConfigurationError(f"action set {name!r} must be a table")
    action_ids = raw.get("actions")
    if (
        not isinstance(action_ids, list)
        or not action_ids
        or not all(isinstance(action_id, str) for action_id in action_ids)
    ):
        raise ActionConfigurationError(
            f"action set {name!r} actions must be a non-empty list of action names"
        )
    if len(set(action_ids)) != len(action_ids):
        raise ActionConfigurationError(f"action set {name!r} contains duplicate actions")
    resolved: list[Action] = []
    for action_id in action_ids:
        action = actions.get(action_id)
        if action is None:
            raise ActionConfigurationError(
                f"action set {name!r} references unknown action {action_id!r}"
            )
        resolved.append(action)
    cooldown = raw.get("cooldown_seconds")
    if isinstance(cooldown, bool) or not isinstance(cooldown, int | float) or cooldown <= 0:
        raise ActionConfigurationError(
            f"action set {name!r} cooldown_seconds must be a positive number"
        )
    if cooldown > 86400:
        raise ActionConfigurationError(
            f"action set {name!r} cooldown_seconds must not exceed 86400"
        )
    return ActionPlan(name=name, cooldown_seconds=float(cooldown), actions=tuple(resolved))


def parse_action_configuration(document: str) -> ActionConfiguration:
    """Parse and fully validate one action configuration document."""
    try:
        raw = tomllib.loads(document)
    except tomllib.TOMLDecodeError as exc:
        raise ActionConfigurationError(f"invalid TOML: {exc}") from exc
    unknown = set(raw) - {"version", "actions", "action_sets", "failures"}
    if unknown:
        raise ActionConfigurationError(f"unknown top-level keys: {', '.join(sorted(unknown))}")
    if raw.get("version") != 1:
        raise ActionConfigurationError("version must be 1")

    actions_raw = _mapping(raw, "actions")
    actions: dict[str, Action] = {}
    for action_id, action_raw in actions_raw.items():
        actions[_identifier(action_id, "action name")] = _parse_action(action_id, action_raw)

    sets_raw = _mapping(raw, "action_sets")
    action_sets: dict[str, ActionPlan] = {}
    for set_name, set_raw in sets_raw.items():
        _identifier(set_name, "action set name")
        action_sets[set_name] = _parse_plan(set_name, set_raw, actions)

    failures_raw = _mapping(raw, "failures", required=False)
    failures: dict[DenialReason, ActionPlan] = {}
    for reason_name, set_name in failures_raw.items():
        try:
            reason = DenialReason(reason_name)
        except ValueError as exc:
            raise ActionConfigurationError(f"unknown failure reason {reason_name!r}") from exc
        if reason not in FAILURE_REASONS:
            raise ActionConfigurationError(
                f"failure reason {reason_name!r} cannot dispatch actions"
            )
        if not isinstance(set_name, str) or set_name not in action_sets:
            raise ActionConfigurationError(
                f"failure {reason_name!r} references unknown action set {set_name!r}"
            )
        failures[reason] = action_sets[set_name]

    return ActionConfiguration(
        actions=MappingProxyType(actions),
        action_sets=MappingProxyType(action_sets),
        failures=MappingProxyType(failures),
    )


def load_action_configuration(path: Path) -> ActionConfiguration:
    try:
        document = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ActionConfigurationError(
            f"cannot read action configuration: {type(exc).__name__}"
        ) from exc
    return parse_action_configuration(document)


class ActionRegistry:
    """Holds the active action configuration and reloads it on file changes."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._configuration = EMPTY_CONFIGURATION
        self._stamp: tuple[int, int] | None = None
        self._load_error: str | None = None
        if path is not None:
            self.reload()

    @property
    def configuration(self) -> ActionConfiguration:
        self._refresh()
        with self._lock:
            return self._configuration

    @property
    def load_error(self) -> str | None:
        self._refresh()
        with self._lock:
            return self._load_error

    def reload(self) -> bool:
        """Load the file if it changed; keep the previous configuration on failure."""
        with self._lock:
            if self._path is None:
                self._configuration = EMPTY_CONFIGURATION
                self._load_error = None
                return True
            try:
                stat = self._path.stat()
                stamp = (stat.st_mtime_ns, stat.st_size)
            except OSError as exc:
                self._load_error = f"cannot find action configuration ({type(exc).__name__})"
                return False
            if stamp == self._stamp:
                return self._load_error is None
            self._stamp = stamp
            try:
                configuration = load_action_configuration(self._path)
            except ActionConfigurationError as exc:
                self._load_error = str(exc)
                logger.error("action configuration rejected; keeping last valid file: %s", exc)
                return False
            self._configuration = configuration
            self._load_error = None
            logger.info(
                "loaded action configuration: %d actions, %d action sets, %d failure rules",
                len(configuration.actions),
                len(configuration.action_sets),
                len(configuration.failures),
            )
            return True

    def _refresh(self) -> None:
        if self._path is not None:
            self.reload()
