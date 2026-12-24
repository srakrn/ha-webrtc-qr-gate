from __future__ import annotations

from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from schimudtaccess.config import Settings
from schimudtaccess.credentials import GateCommandResult
from schimudtaccess.gate import (
    GateState,
    HomeAssistantGateController,
    MockGateController,
    UnavailableGateController,
    build_gate_controller,
)


def ha_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "ha_url": "http://ha.test",
        "ha_token": "test-ha-token",
        "ha_gate_entity_id": "cover.carport_gate",
        "ha_gate_state_entity_id": "cover.carport_gate",
        "ha_timeout_seconds": 1.0,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_home_assistant_state_mapping_and_headers() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.headers["Authorization"] == "Bearer test-ha-token"
        return httpx.Response(200, json={"state": "closed"})

    controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
    status = controller.get_state()

    assert status.state is GateState.CLOSED
    assert status.detail == "closed"
    assert requests[0].method == "GET"
    assert unquote(str(requests[0].url)) == "http://ha.test/api/states/cover.carport_gate"
    assert "test-ha-token" not in repr(controller)


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"state": "closed"}, GateState.CLOSED),
        ({"state": "open"}, GateState.OPEN),
        ({"state": "opening"}, GateState.MOVING),
        ({"state": "closing"}, GateState.MOVING),
        ({"state": "unknown"}, GateState.UNKNOWN),
        ({"state": "unavailable"}, GateState.UNAVAILABLE),
        ({}, GateState.UNKNOWN),
    ],
)
def test_home_assistant_state_values(payload: dict[str, Any], expected: GateState) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
    assert controller.get_state().state is expected


def test_home_assistant_state_errors_are_unavailable() -> None:
    def status_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    def network_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    for handler in (status_handler, timeout_handler, network_handler):
        controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
        status = controller.get_state()
        assert status.state is GateState.UNAVAILABLE
        assert "test-ha-token" not in status.detail


def test_home_assistant_open_uses_explicit_open_service_only() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=[])

    controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
    outcome = controller.open_gate()

    assert outcome.result is GateCommandResult.SUBMITTED
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert request.url.path == "/api/services/cover/open_cover"
    assert request.content == b'{"entity_id":"cover.carport_gate"}'
    assert request.headers["Authorization"] == "Bearer test-ha-token"
    assert "test-ha-token" not in repr(outcome)


@pytest.mark.parametrize(
    ("response_factory", "expected"),
    [
        (lambda request: httpx.Response(200, json=[]), GateCommandResult.SUBMITTED),
        (lambda request: httpx.Response(400, json={}), GateCommandResult.FAILED),
        (lambda request: httpx.Response(404, json={}), GateCommandResult.FAILED),
        (lambda request: httpx.Response(500, json={}), GateCommandResult.AMBIGUOUS),
        (
            lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("timeout", request=request)),
            GateCommandResult.AMBIGUOUS,
        ),
        (
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused", request=request)),
            GateCommandResult.AMBIGUOUS,
        ),
    ],
)
def test_home_assistant_open_command_result_mapping(
    response_factory: Any, expected: GateCommandResult
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return response_factory(request)

    controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
    assert controller.open_gate().result is expected


def test_home_assistant_health_checks_api_root() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/"
        return httpx.Response(200, json={"message": "API running."})

    controller = HomeAssistantGateController(ha_settings(), client=make_client(handler))
    assert controller.health() is True


def test_home_assistant_requires_explicit_configuration() -> None:
    with pytest.raises(ValueError):
        HomeAssistantGateController(Settings(_env_file=None))
    with pytest.raises(ValueError):
        HomeAssistantGateController(ha_settings(ha_token=""))
    controller = build_gate_controller(Settings(_env_file=None, gate_controller="home_assistant"))
    assert isinstance(controller, UnavailableGateController)
    assert controller.get_state().state is GateState.UNAVAILABLE
    assert controller.open_gate().result is GateCommandResult.FAILED


def test_mock_gate_controller_defaults_and_transitions() -> None:
    controller = MockGateController()
    assert controller.get_state().state is GateState.CLOSED
    assert controller.health() is True
    outcome = controller.open_gate()
    assert outcome.result is GateCommandResult.SUBMITTED
    assert controller.get_state().state is GateState.OPEN
    assert len(controller.commands) == 1
    assert build_gate_controller(Settings(_env_file=None)).__class__ is MockGateController
