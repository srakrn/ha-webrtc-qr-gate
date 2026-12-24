from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from schimudtaccess.config import Settings
from schimudtaccess.events import AccessEvent, GenericQrEvent
from schimudtaccess.publisher import (
    MqttPublisher,
    StatusReporter,
    access_event_payload,
    build_state_messages,
    discovery_configs,
    generic_qr_event_payload,
)
from schimudtaccess.runtime import RuntimeSnapshot

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


class FakeReasonCode:
    def __init__(self, failed: bool = False) -> None:
        self.is_failure = failed


class FakeClient:
    def __init__(self, *, connected: bool = True) -> None:
        self.connected = connected
        self.published: list[tuple[str, str, int, bool]] = []
        self.subscribed: list[tuple[str, int]] = []
        self.connect_args: tuple[Any, ...] | None = None
        self.loop_started = False
        self.loop_stopped = False
        self.disconnected = False

    def is_connected(self) -> bool:
        return self.connected

    def connect_async(self, host: str, port: int, keepalive: int = 60) -> None:
        self.connect_args = (host, port, keepalive)

    def loop_start(self) -> None:
        self.loop_started = True

    def loop_stop(self) -> None:
        self.loop_stopped = True

    def publish(self, topic: str, payload: str, *, qos: int = 0, retain: bool = False) -> None:
        self.published.append((topic, payload, qos, retain))

    def subscribe(self, topic: str, qos: int = 1) -> None:
        self.subscribed.append((topic, qos))

    def disconnect(self) -> None:
        self.disconnected = True


def mqtt_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "mqtt_host": "broker.test",
        "mqtt_port": 1883,
        "mqtt_topic_prefix": "schimudtaccess",
        "mqtt_discovery_prefix": "homeassistant",
        "mqtt_publish_interval_seconds": 0.01,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def snapshot(**overrides: Any) -> RuntimeSnapshot:
    values: dict[str, Any] = {
        "scanner_enabled": True,
        "scanner_running": True,
        "scanner_available": True,
        "camera_stream_available": True,
        "scanner_fps": 2.75,
        "last_scan_at": T0,
        "last_authorised_access_at": T0,
        "last_denied_access_at": None,
        "total_successful_accesses": 3,
        "total_denied_accesses": 2,
        "last_action_at": T0,
        "last_action_result": "accepted",
        "ha_connected": True,
        "service_healthy": True,
    }
    values.update(overrides)
    return RuntimeSnapshot(**values)


def test_discovery_configs_cover_required_entities() -> None:
    settings = mqtt_settings()
    configs = discovery_configs(settings)
    by_object = {topic.split("/")[2]: payload for topic, payload in configs.items()}

    expected_objects = {
        "schimudtaccess_scanner_available",
        "schimudtaccess_camera_stream_available",
        "schimudtaccess_scanner_fps",
        "schimudtaccess_last_scan",
        "schimudtaccess_last_authorised_access",
        "schimudtaccess_last_denied_access",
        "schimudtaccess_total_successful_accesses",
        "schimudtaccess_total_denied_accesses",
        "schimudtaccess_service_health",
        "schimudtaccess_scanner_enabled",
    }
    assert expected_objects <= set(by_object)
    switch = by_object["schimudtaccess_scanner_enabled"]
    assert switch["command_topic"] == "schimudtaccess/scanner/enabled/set"
    assert switch["state_topic"] == "schimudtaccess/scanner/enabled"
    assert switch["payload_on"] == "ON"
    assert switch["device"]["identifiers"] == ["schimudtaccess"]
    for payload in configs.values():
        assert payload["availability_topic"] == "schimudtaccess/availability"


def test_state_messages_and_access_event_payload() -> None:
    settings = mqtt_settings()
    messages = build_state_messages(settings, snapshot(last_denied_access_at=None))

    assert messages["schimudtaccess/scanner/available"] == "ON"
    assert messages["schimudtaccess/camera/stream_available"] == "ON"
    assert messages["schimudtaccess/scanner/fps"] == "2.75"
    assert messages["schimudtaccess/counters/successful"] == "3"
    assert messages["schimudtaccess/counters/denied"] == "2"
    assert messages["schimudtaccess/scanner/enabled"] == "ON"
    assert messages["schimudtaccess/last_denied_access"] == "None"

    event = AccessEvent(
        audit_event_id=7,
        timestamp=T0,
        credential_id="cred-1",
        credential_name="Visitor",
        authorised=True,
        denial_reason=None,
        action_set="carport_entry",
        action_result="accepted",
    )
    payload = json.loads(access_event_payload(event))
    assert payload["audit_event_id"] == 7
    assert payload["credential_id"] == "cred-1"
    assert payload["action_set"] == "carport_entry"
    assert payload["action_result"] == "accepted"
    assert "token" not in payload

    generic_event = GenericQrEvent(
        timestamp=T0,
        qr_fingerprint="abcdef012345",
        action_set="QR notification",
        action_result="accepted",
    )
    generic_payload = json.loads(generic_qr_event_payload(generic_event))
    assert generic_payload["qr_fingerprint"] == "abcdef012345"
    assert generic_payload["action_set"] == "QR notification"
    assert "content" not in generic_payload


def test_mqtt_publisher_connect_publishes_discovery_and_state() -> None:
    settings = mqtt_settings()
    client = FakeClient(connected=False)
    commands: list[bool] = []
    publisher = MqttPublisher(settings, on_scanner_command=commands.append, client=client)
    publisher.publish_snapshot(snapshot())
    assert client.published == []

    publisher.start()
    assert client.connect_args == ("broker.test", 1883, 60)
    assert client.loop_started is True

    client.connected = True
    publisher._on_connect(client, None, None, FakeReasonCode(False))
    published = {topic: (payload, qos, retain) for topic, payload, qos, retain in client.published}
    assert published["schimudtaccess/availability"][0] == "online"
    assert published["schimudtaccess/availability"][2] is True
    assert published["schimudtaccess/scanner/available"][0] == "ON"
    assert published["schimudtaccess/scanner/fps"][0] == "2.75"
    assert published["schimudtaccess/status"][2] is True
    assert "homeassistant/switch/schimudtaccess_scanner_enabled/config" in published
    assert client.subscribed == [("schimudtaccess/scanner/enabled/set", 1)]

    class Message:
        topic = "schimudtaccess/scanner/enabled/set"
        payload = b"ON"

    publisher._on_message(client, None, Message())
    assert commands == [True]
    Message.payload = b"invalid"  # type: ignore[assignment]
    publisher._on_message(client, None, Message())
    assert commands == [True]
    Message.payload = b"OFF"  # type: ignore[assignment]
    publisher._on_message(client, None, Message())
    assert commands == [True, False]


def test_mqtt_publisher_events_only_when_connected_and_close() -> None:
    settings = mqtt_settings()
    client = FakeClient(connected=True)
    publisher = MqttPublisher(settings, client=client)
    publisher.start()
    event = AccessEvent(
        audit_event_id=1,
        timestamp=T0,
        credential_id="cred-1",
        credential_name="Visitor",
        authorised=False,
        denial_reason="revoked",
    )
    publisher.publish_access_event(event)
    topics = [item[0] for item in client.published]
    assert "schimudtaccess/event/access" in topics
    event_publishes = [
        item for item in client.published if item[0].startswith("schimudtaccess/event/")
    ]
    assert all("revoked" in item[1] for item in event_publishes)

    client.published.clear()
    generic_event = GenericQrEvent(
        timestamp=T0,
        qr_fingerprint="abcdef012345",
        action_set="QR notification",
        action_result="accepted",
    )
    publisher.publish_generic_qr_event(generic_event)
    assert client.published[0][0] == "schimudtaccess/event/generic_qr"
    assert json.loads(client.published[0][1])["qr_fingerprint"] == "abcdef012345"

    client.published.clear()
    client.connected = False
    publisher.publish_snapshot(snapshot())
    publisher.publish_access_event(event)
    publisher.publish_generic_qr_event(generic_event)
    assert client.published == []

    client.connected = True
    publisher.close()
    offline = [item for item in client.published if item[0] == "schimudtaccess/availability"]
    assert offline and offline[-1][1] == "offline"
    assert client.disconnected is True
    assert client.loop_stopped is True


def test_status_reporter_publishes_snapshot() -> None:
    published: list[RuntimeSnapshot] = []

    class Publisher:
        def publish_snapshot(self, item: RuntimeSnapshot) -> None:
            published.append(item)

        def publish_access_event(self, event: AccessEvent) -> None:
            return None

        def publish_generic_qr_event(self, event: GenericQrEvent) -> None:
            return None

        def close(self) -> None:
            return None

    ticks = [0]

    def on_tick() -> None:
        ticks[0] += 1

    reporter = StatusReporter(
        publisher=Publisher(),
        get_snapshot=lambda: snapshot(scanner_fps=1.5),
        interval_seconds=0.01,
        on_tick=on_tick,
    )
    reporter.run_once()
    assert ticks == [1]
    assert len(published) == 1
    assert published[0].scanner_fps == 1.5
