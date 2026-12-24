"""Home Assistant MQTT discovery, state publishing and structured events."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

from schimudtaccess import __version__
from schimudtaccess.config import Settings
from schimudtaccess.events import AccessEvent, GenericQrEvent
from schimudtaccess.runtime import RuntimeSnapshot

logger = logging.getLogger(__name__)

AVAILABILITY_PAYLOAD_ONLINE = "online"
AVAILABILITY_PAYLOAD_OFFLINE = "offline"


class Publisher(Protocol):
    def publish_snapshot(self, snapshot: RuntimeSnapshot) -> None: ...

    def publish_access_event(self, event: AccessEvent) -> None: ...

    def publish_generic_qr_event(self, event: GenericQrEvent) -> None: ...

    def close(self) -> None: ...


class NullPublisher:
    def publish_snapshot(self, snapshot: RuntimeSnapshot) -> None:
        return None

    def publish_access_event(self, event: AccessEvent) -> None:
        return None

    def publish_generic_qr_event(self, event: GenericQrEvent) -> None:
        return None

    def close(self) -> None:
        return None


def _device_info() -> dict[str, object]:
    return {
        "identifiers": ["schimudtaccess"],
        "name": "SchimudtAccess",
        "manufacturer": "Schimudt",
        "model": "QR physical access control",
        "sw_version": __version__,
    }


def _common_availability(topic_prefix: str) -> dict[str, object]:
    return {
        "availability_topic": f"{topic_prefix}/availability",
        "payload_available": AVAILABILITY_PAYLOAD_ONLINE,
        "payload_not_available": AVAILABILITY_PAYLOAD_OFFLINE,
    }


def discovery_configs(settings: Settings) -> dict[str, dict[str, object]]:
    """Return ``discovery topic -> config dict`` for Home Assistant MQTT discovery."""
    prefix = settings.mqtt_topic_prefix
    discovery_prefix = settings.mqtt_discovery_prefix
    availability = _common_availability(prefix)
    device = _device_info()

    def topic(component: str, object_id: str) -> str:
        return f"{discovery_prefix}/{component}/schimudtaccess_{object_id}/config"

    configs: dict[str, dict[str, object]] = {
        topic("binary_sensor", "scanner_available"): {
            "name": "Scanner available",
            "unique_id": "schimudtaccess_scanner_available",
            "state_topic": f"{prefix}/scanner/available",
            "payload_on": "ON",
            "payload_off": "OFF",
            "device_class": "connectivity",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("binary_sensor", "camera_stream_available"): {
            "name": "Camera stream available",
            "unique_id": "schimudtaccess_camera_stream_available",
            "state_topic": f"{prefix}/camera/stream_available",
            "payload_on": "ON",
            "payload_off": "OFF",
            "device_class": "connectivity",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("sensor", "scanner_fps"): {
            "name": "Scanner processing FPS",
            "unique_id": "schimudtaccess_scanner_fps",
            "state_topic": f"{prefix}/scanner/fps",
            "unit_of_measurement": "FPS",
            "state_class": "measurement",
            "suggested_display_precision": 2,
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("sensor", "last_scan"): {
            "name": "Last successful scan",
            "unique_id": "schimudtaccess_last_scan",
            "state_topic": f"{prefix}/last_scan",
            "device_class": "timestamp",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("sensor", "last_authorised_access"): {
            "name": "Last authorised access",
            "unique_id": "schimudtaccess_last_authorised_access",
            "state_topic": f"{prefix}/last_authorised_access",
            "device_class": "timestamp",
            **availability,
            "device": device,
        },
        topic("sensor", "last_denied_access"): {
            "name": "Last denied access",
            "unique_id": "schimudtaccess_last_denied_access",
            "state_topic": f"{prefix}/last_denied_access",
            "device_class": "timestamp",
            **availability,
            "device": device,
        },
        topic("sensor", "total_successful_accesses"): {
            "name": "Total successful accesses",
            "unique_id": "schimudtaccess_total_successful_accesses",
            "state_topic": f"{prefix}/counters/successful",
            "state_class": "total_increasing",
            **availability,
            "device": device,
        },
        topic("sensor", "total_denied_accesses"): {
            "name": "Total denied accesses",
            "unique_id": "schimudtaccess_total_denied_accesses",
            "state_topic": f"{prefix}/counters/denied",
            "state_class": "total_increasing",
            **availability,
            "device": device,
        },
        topic("binary_sensor", "service_health"): {
            "name": "Service health",
            "unique_id": "schimudtaccess_service_health",
            "state_topic": f"{prefix}/service/health",
            "payload_on": "ON",
            "payload_off": "OFF",
            "device_class": "connectivity",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("binary_sensor", "home_assistant_connected"): {
            "name": "Home Assistant connected",
            "unique_id": "schimudtaccess_home_assistant_connected",
            "state_topic": f"{prefix}/home_assistant/connected",
            "payload_on": "ON",
            "payload_off": "OFF",
            "device_class": "connectivity",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("sensor", "last_action"): {
            "name": "Last action dispatch",
            "unique_id": "schimudtaccess_last_action",
            "state_topic": f"{prefix}/last_action",
            "device_class": "timestamp",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("sensor", "last_action_result"): {
            "name": "Last action result",
            "unique_id": "schimudtaccess_last_action_result",
            "state_topic": f"{prefix}/last_action_result",
            "entity_category": "diagnostic",
            **availability,
            "device": device,
        },
        topic("switch", "scanner_enabled"): {
            "name": "Scanner enabled",
            "unique_id": "schimudtaccess_scanner_enabled",
            "state_topic": f"{prefix}/scanner/enabled",
            "command_topic": f"{prefix}/scanner/enabled/set",
            "payload_on": "ON",
            "payload_off": "OFF",
            "optimistic": False,
            "retain": False,
            **availability,
            "device": device,
        },
    }
    return configs


def _format_timestamp_or_none(value: datetime | None) -> str:
    if value is None:
        return "None"
    return value.isoformat(timespec="seconds")


def build_state_messages(settings: Settings, snapshot: RuntimeSnapshot) -> dict[str, str]:
    prefix = settings.mqtt_topic_prefix
    return {
        f"{prefix}/scanner/available": "ON" if snapshot.scanner_available else "OFF",
        f"{prefix}/scanner/enabled": "ON" if snapshot.scanner_enabled else "OFF",
        f"{prefix}/camera/stream_available": "ON" if snapshot.camera_stream_available else "OFF",
        f"{prefix}/scanner/fps": f"{snapshot.scanner_fps:.2f}",
        f"{prefix}/last_scan": _format_timestamp_or_none(snapshot.last_scan_at),
        f"{prefix}/last_authorised_access": _format_timestamp_or_none(
            snapshot.last_authorised_access_at
        ),
        f"{prefix}/last_denied_access": _format_timestamp_or_none(snapshot.last_denied_access_at),
        f"{prefix}/counters/successful": str(snapshot.total_successful_accesses),
        f"{prefix}/counters/denied": str(snapshot.total_denied_accesses),
        f"{prefix}/service/health": "ON" if snapshot.service_healthy else "OFF",
        f"{prefix}/home_assistant/connected": "ON" if snapshot.ha_connected else "OFF",
        f"{prefix}/last_action": _format_timestamp_or_none(snapshot.last_action_at),
        f"{prefix}/last_action_result": snapshot.last_action_result or "None",
    }


def access_event_payload(event: AccessEvent) -> str:
    return json.dumps(event.to_dict(), sort_keys=True, separators=(",", ":"))


def generic_qr_event_payload(event: GenericQrEvent) -> str:
    return json.dumps(event.to_dict(), sort_keys=True, separators=(",", ":"))


class MqttPublisher:
    """Paho MQTT publisher exposing discovery entities and structured events."""

    def __init__(
        self,
        settings: Settings,
        *,
        on_scanner_command: Callable[[bool], None] | None = None,
        client: Any | None = None,
    ) -> None:
        self._settings = settings
        self._topic_prefix = settings.mqtt_topic_prefix
        self._discovery_prefix = settings.mqtt_discovery_prefix
        self._availability_topic = f"{self._topic_prefix}/availability"
        self._event_topic = f"{self._topic_prefix}/event/access"
        self._generic_qr_event_topic = f"{self._topic_prefix}/event/generic_qr"
        self._command_topic = f"{self._topic_prefix}/scanner/enabled/set"
        self._on_scanner_command = on_scanner_command
        self._owns_client = client is None
        self._client = client or self._create_client()
        self._lock = threading.Lock()
        self._latest_snapshot: RuntimeSnapshot | None = None
        self._started = False

    def _create_client(self) -> Any:
        client = mqtt.Client(
            callback_api_version=CallbackAPIVersion.VERSION2,
            client_id=self._settings.mqtt_client_id,
            protocol=mqtt.MQTTv311,
        )
        username = self._settings.mqtt_username
        password = (
            self._settings.mqtt_password.get_secret_value()
            if self._settings.mqtt_password is not None
            else None
        )
        if username:
            client.username_pw_set(username, password)
        if self._settings.mqtt_tls:
            client.tls_set()
        client.will_set(
            self._availability_topic,
            AVAILABILITY_PAYLOAD_OFFLINE,
            qos=1,
            retain=True,
        )
        client.on_connect = self._on_connect
        client.on_message = self._on_message
        client.on_disconnect = self._on_disconnect
        return client

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        try:
            self._client.connect_async(
                self._settings.mqtt_host, self._settings.mqtt_port, keepalive=60
            )
            self._client.loop_start()
        except Exception as exc:  # pragma: no cover - paho/network dependent
            logger.error("MQTT publisher could not start: %s", type(exc).__name__)

    def _on_connect(
        self,
        client: Any,
        userdata: object,
        flags: object,
        reason_code: object,
        properties: object = None,
    ) -> None:
        try:
            failed = getattr(reason_code, "is_failure", False)
            if callable(failed):
                failed = failed()
            if failed:
                logger.warning("MQTT connection failed: %s", reason_code)
                return
            client.publish(
                self._availability_topic,
                AVAILABILITY_PAYLOAD_ONLINE,
                qos=1,
                retain=True,
            )
            for topic, config in discovery_configs(self._settings).items():
                client.publish(
                    topic,
                    json.dumps(config, sort_keys=True, separators=(",", ":")),
                    qos=0,
                    retain=True,
                )
            client.subscribe(self._command_topic, qos=1)
            snapshot = self._latest_snapshot
            if snapshot is not None:
                self._publish_snapshot_to_client(snapshot)
        except Exception as exc:  # pragma: no cover - defensive against paho callbacks
            logger.error("MQTT connect callback failed: %s", type(exc).__name__)

    def _on_message(self, client: Any, userdata: object, message: Any) -> None:
        if getattr(message, "topic", None) != self._command_topic:
            return
        payload = getattr(message, "payload", b"")
        if isinstance(payload, bytes):
            text = payload.decode("utf-8", errors="replace").strip().upper()
        else:
            text = str(payload).strip().upper()
        if text not in {"ON", "OFF"}:
            logger.warning("ignored invalid scanner command payload")
            return
        if self._on_scanner_command is not None:
            try:
                self._on_scanner_command(text == "ON")
            except Exception as exc:
                logger.error("scanner command handler failed: %s", type(exc).__name__)

    def _on_disconnect(
        self,
        client: Any,
        userdata: object,
        disconnect_flags: object,
        reason_code: object,
        properties: object = None,
    ) -> None:
        logger.warning("MQTT disconnected: %s", reason_code)

    def publish_snapshot(self, snapshot: RuntimeSnapshot) -> None:
        with self._lock:
            self._latest_snapshot = snapshot
        if self._is_connected():
            self._publish_snapshot_to_client(snapshot)

    def _publish_snapshot_to_client(self, snapshot: RuntimeSnapshot) -> None:
        messages = build_state_messages(self._settings, snapshot)
        messages[f"{self._topic_prefix}/status"] = json.dumps(
            {
                "scanner_available": snapshot.scanner_available,
                "scanner_enabled": snapshot.scanner_enabled,
                "camera_stream_available": snapshot.camera_stream_available,
                "scanner_fps": snapshot.scanner_fps,
                "total_successful_accesses": snapshot.total_successful_accesses,
                "total_denied_accesses": snapshot.total_denied_accesses,
                "service_healthy": snapshot.service_healthy,
                "ha_connected": snapshot.ha_connected,
                "last_action_result": snapshot.last_action_result,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        self._publish_many(messages, retain=True)

    def publish_access_event(self, event: AccessEvent) -> None:
        if self._is_connected():
            self._publish_raw(self._event_topic, access_event_payload(event), qos=1, retain=False)

    def publish_generic_qr_event(self, event: GenericQrEvent) -> None:
        if self._is_connected():
            self._publish_raw(
                self._generic_qr_event_topic,
                generic_qr_event_payload(event),
                qos=1,
                retain=False,
            )

    def _is_connected(self) -> bool:
        is_connected = getattr(self._client, "is_connected", None)
        if callable(is_connected):
            try:
                return bool(is_connected())
            except Exception:  # pragma: no cover - defensive
                return False
        return True

    def _publish_many(self, messages: dict[str, str], *, retain: bool) -> None:
        for topic, payload in messages.items():
            self._publish_raw(topic, payload, qos=0, retain=retain)

    def _publish_raw(self, topic: str, payload: str, *, qos: int, retain: bool) -> None:
        try:
            self._client.publish(topic, payload, qos=qos, retain=retain)
        except Exception as exc:  # pragma: no cover - paho/network dependent
            logger.error("MQTT publish failed for %s: %s", topic, type(exc).__name__)

    def close(self) -> None:
        if not self._started:
            return
        self._started = False
        try:
            if self._is_connected():
                self._client.publish(
                    self._availability_topic,
                    AVAILABILITY_PAYLOAD_OFFLINE,
                    qos=1,
                    retain=True,
                )
            self._client.disconnect()
            self._client.loop_stop()
        except Exception as exc:  # pragma: no cover - paho/network dependent
            logger.error("MQTT publisher close failed: %s", type(exc).__name__)


class StatusReporter:
    """Periodically publishes runtime snapshots to the configured publisher."""

    def __init__(
        self,
        *,
        publisher: Publisher,
        get_snapshot: Callable[[], RuntimeSnapshot],
        interval_seconds: float,
        on_tick: Callable[[], None] | None = None,
    ) -> None:
        self._publisher = publisher
        self._get_snapshot = get_snapshot
        self._interval = interval_seconds
        self._on_tick = on_tick
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="status-reporter", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.run_once()
            self._stop.wait(self._interval)

    def run_once(self) -> None:
        if self._on_tick is not None:
            try:
                self._on_tick()
            except Exception as exc:
                logger.debug("status tick failed: %s", type(exc).__name__)
        try:
            self._publisher.publish_snapshot(self._get_snapshot())
        except Exception as exc:
            logger.debug("status publish failed: %s", type(exc).__name__)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
