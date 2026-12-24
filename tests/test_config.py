from __future__ import annotations

import pytest
from pydantic import ValidationError

from schimudtaccess.config import ScanRegion, Settings


def make_settings(**values: object) -> Settings:
    return Settings(_env_file=None, **values)


def test_safe_defaults() -> None:
    settings = make_settings()

    assert settings.dry_run is True
    assert settings.scanner_enabled is False
    assert settings.scan_fps == 3.0
    assert settings.scan_width == 640
    assert settings.scan_height == 480
    assert settings.rtsp_url is None
    assert settings.rtsp_url_value is None
    assert settings.scan_region_value is None
    assert settings.scan_lens_correction is False


def test_secret_rtsp_url_is_not_exposed_in_repr() -> None:
    settings = make_settings(rtsp_url="rtsp://user:supersecret@10.1.2.96:8554/tapo_d235_sd")

    assert settings.rtsp_url_value == "rtsp://user:supersecret@10.1.2.96:8554/tapo_d235_sd"
    assert "supersecret" not in repr(settings)
    assert "supersecret" not in str(settings)


def test_empty_secret_values_become_none() -> None:
    settings = make_settings(rtsp_url="", ha_token="", mqtt_password="", oidc_client_secret="")

    assert settings.rtsp_url is None
    assert settings.ha_token is None
    assert settings.mqtt_password is None
    assert settings.oidc_client_secret is None


@pytest.mark.parametrize("url", ["http://10.1.2.96/stream", "10.1.2.96:8554/x", "file:///tmp/x"])
def test_non_rtsp_url_is_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(rtsp_url=url)


def test_scan_region_parsing() -> None:
    settings = make_settings(scan_region=" 10, 20, 300, 200 ")

    region = settings.scan_region_value
    assert region == ScanRegion(10, 20, 300, 200)
    assert region is not None
    assert (region.x, region.y, region.width, region.height) == (10, 20, 300, 200)


@pytest.mark.parametrize(
    "value",
    ["1,2,3", "-1,0,10,10", "0,0,0,10", "0,0,10,0", "a,b,c,d", "0,0,10,10,5"],
)
def test_invalid_scan_region_is_rejected(value: str) -> None:
    with pytest.raises((ValidationError, ValueError)):
        make_settings(scan_region=value)


@pytest.mark.parametrize(
    "values",
    [
        {"scan_fps": 0},
        {"scan_fps": 31},
        {"scan_width": 0},
        {"scan_height": 8192},
        {"scan_width": -10},
        {"scan_lens_k1": -1.01},
        {"scan_lens_k2": "nan"},
        {"scan_lens_cx": -0.01},
        {"scan_lens_cy": 1.01},
        {"frame_buffer_size": 0},
        {"frame_buffer_size": 33},
        {"duplicate_suppression_seconds": 0},
        {"stale_frame_seconds": 0},
        {"stream_startup_timeout_seconds": 0},
        {"stream_stall_timeout_seconds": 0},
        {"reconnect_min_seconds": 0},
        {"healthy_stream_seconds": 0},
        {"reconnect_min_seconds": 5, "reconnect_max_seconds": 2},
        {"ffmpeg_hwaccel": "vaapi; rm -rf /"},
    ],
)
def test_invalid_scan_settings_are_rejected(values: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_settings(**values)


def test_scanner_lock_file_is_next_to_database() -> None:
    settings = make_settings(database_path="/var/lib/schimudtaccess/state.db")

    assert str(settings.scanner_lock_file) == "/var/lib/schimudtaccess/scanner.lock"


def test_phase2_defaults() -> None:
    settings = make_settings()

    assert settings.timezone == "Asia/Bangkok"
    assert not hasattr(settings, "access_point")
    assert settings.audit_retention_days == 90


@pytest.mark.parametrize(
    "values",
    [
        {"timezone": "Mars/Olympus"},
        {"timezone": ""},
        {"audit_retention_days": 0},
        {"audit_retention_days": 3651},
    ],
)
def test_invalid_credential_engine_settings_are_rejected(values: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_settings(**values)


def test_phase3_and_4_defaults() -> None:
    settings = make_settings()

    assert not hasattr(settings, "actions_config_path")
    assert settings.dispatch_in_flight_seconds == 30.0
    assert settings.mqtt_discovery_prefix == "homeassistant"
    assert settings.mqtt_topic_prefix == "schimudtaccess"
    assert settings.mqtt_configured is False
    assert settings.ha_configured is False
    assert settings.oidc_configured is False
    assert settings.session_cookie_secure is True
    assert settings.ha_verify_tls is True


@pytest.mark.parametrize(
    "values",
    [
        {"ha_timeout_seconds": 0},
        {"dispatch_in_flight_seconds": 0},
        {"ha_url": "ftp://home.test"},
        {"oidc_issuer": "not-a-url"},
        {"oidc_redirect_uri": "javascript:alert(1)"},
        {"mqtt_port": 0},
        {"mqtt_port": 70000},
        {"mqtt_topic_prefix": "bad/#"},
        {"mqtt_discovery_prefix": "bad/+"},
        {"mqtt_client_id": "bad client"},
        {"mqtt_publish_interval_seconds": 0},
        {"oidc_scopes": "   "},
        {"oidc_timeout_seconds": 0},
        {"session_secret": "too-short"},
        {"session_cookie_name": "bad cookie"},
        {"session_max_age_seconds": 10},
    ],
)
def test_invalid_phase3_phase4_settings_are_rejected(values: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_settings(**values)


def test_oidc_and_mqtt_configured_flags() -> None:
    settings = make_settings(
        oidc_issuer="https://idp.example.test",
        oidc_client_id="client",
        oidc_client_secret="secret",
        oidc_redirect_uri="https://access.example.test/auth/callback",
        oidc_admin_group="app_admin",
        session_secret="x" * 32,
        mqtt_host="broker.example.test",
        ha_url="https://ha.example.test",
        ha_token="token",
    )

    assert settings.oidc_configured is True
    assert settings.mqtt_configured is True
    assert settings.ha_configured is True
    assert make_settings(ha_url="https://ha.example.test").ha_configured is False
    assert make_settings(ha_token="token").ha_configured is False
