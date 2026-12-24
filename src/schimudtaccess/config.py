"""Application configuration loaded from ``SCHIMUDTACCESS_*`` environment variables."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_REGION_RE = re.compile(r"^\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*$")
_HWACCEL_RE = re.compile(r"^[A-Za-z0-9_]*$")
_ACCESS_POINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MQTT_TOPIC_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MQTT_TOPIC_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_/-]{0,127}$")
_GATE_CONTROLLERS = frozenset({"mock", "home_assistant"})


class ConfigurationError(ValueError):
    """Raised when configuration is invalid or unsafe for the current phase."""


class ScanRegion:
    """Optional crop region in full-frame pixels after any lens correction."""

    __slots__ = ("height", "width", "x", "y")

    def __init__(self, x: int, y: int, width: int, height: int) -> None:
        if x < 0 or y < 0:
            raise ValueError("scan region x and y must be non-negative")
        if width <= 0 or height <= 0:
            raise ValueError("scan region width and height must be positive")
        self.x = x
        self.y = y
        self.width = width
        self.height = height

    @classmethod
    def parse(cls, value: str) -> ScanRegion | None:
        """Parse ``x,y,width,height``; an empty value means the full frame."""
        if not value.strip():
            return None
        match = _REGION_RE.fullmatch(value)
        if match is None:
            raise ValueError("scan region must be 'x,y,width,height' in full-frame pixels")
        x, y, width, height = (int(part) for part in match.groups())
        return cls(x=x, y=y, width=width, height=height)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ScanRegion):
            return NotImplemented
        return (self.x, self.y, self.width, self.height) == (
            other.x,
            other.y,
            other.width,
            other.height,
        )

    def __repr__(self) -> str:
        return f"ScanRegion(x={self.x}, y={self.y}, width={self.width}, height={self.height})"


class LensCorrection(BaseModel):
    """FFmpeg lens correction settings shared by environment and admin configuration."""

    scan_lens_correction: bool = False
    scan_lens_k1: float = Field(default=0.0, ge=-1.0, le=1.0)
    scan_lens_k2: float = Field(default=0.0, ge=-1.0, le=1.0)
    scan_lens_cx: float = Field(default=0.5, ge=0.0, le=1.0)
    scan_lens_cy: float = Field(default=0.5, ge=0.0, le=1.0)


class Settings(BaseSettings, LensCorrection):
    """Runtime settings.

    ``rtsp_url`` is a :class:`SecretStr` so accidental repr/logging does not leak
    camera or go2rtc credentials embedded in the URL.
    """

    model_config = SettingsConfigDict(
        env_prefix="SCHIMUDTACCESS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    log_level: str = "INFO"

    # Administration service
    host: str = "127.0.0.1"
    port: int = 8000

    # Database
    database_path: Path = Path("./data/schimudtaccess.db")

    # Credential engine (Phase 2)
    timezone: str = "Asia/Bangkok"
    access_point: str = "carport_gate"
    audit_retention_days: int = 90

    # Video ingestion
    rtsp_url: SecretStr | None = None
    scan_fps: float = 3.0
    scan_width: int = 640
    scan_height: int = 480
    scan_region: str = ""
    dry_run: bool = True
    scanner_enabled: bool = False

    # Scanner behaviour
    duplicate_suppression_seconds: float = 5.0
    stale_frame_seconds: float = 1.0
    frame_buffer_size: int = 1
    stream_startup_timeout_seconds: float = 45.0
    stream_stall_timeout_seconds: float = 10.0
    reconnect_min_seconds: float = 1.0
    reconnect_max_seconds: float = 5.0
    healthy_stream_seconds: float = 10.0
    ffmpeg_path: str = "ffmpeg"
    ffmpeg_hwaccel: str = ""

    # Home Assistant (Phase 3)
    ha_url: str = ""
    ha_token: SecretStr | None = None
    ha_gate_entity_id: str = ""
    ha_gate_state_entity_id: str = ""
    ha_verify_tls: bool = True
    ha_timeout_seconds: float = 5.0

    # Gate control (Phase 3)
    # "mock" never touches physical hardware; "home_assistant" is explicit opt-in
    gate_controller: str = "mock"
    gate_confirmation_timeout_seconds: float = 5.0
    gate_confirmation_poll_seconds: float = 0.25

    # MQTT (Phase 3)
    mqtt_host: str = ""
    mqtt_port: int = 1883
    mqtt_username: str = ""
    mqtt_password: SecretStr | None = None
    mqtt_tls: bool = False
    mqtt_discovery_prefix: str = "homeassistant"
    mqtt_topic_prefix: str = "schimudtaccess"
    mqtt_client_id: str = "schimudtaccess"
    mqtt_publish_interval_seconds: float = 5.0

    # Admin authentication (OIDC by default)
    auth_mode: Literal["oidc", "local"] = "oidc"
    local_username: str = ""
    local_password_hash: SecretStr | None = None
    local_totp_secret: SecretStr | None = None
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr | None = None
    oidc_redirect_uri: str = ""
    oidc_admin_group: str = ""
    oidc_scopes: str = "openid profile email groups"
    oidc_timeout_seconds: float = 10.0
    session_secret: SecretStr | None = None
    session_cookie_name: str = "schimudtaccess_session"
    session_cookie_secure: bool = True
    session_max_age_seconds: int = 28800

    @field_validator(
        "rtsp_url",
        "ha_token",
        "mqtt_password",
        "oidc_client_secret",
        "local_password_hash",
        "local_totp_secret",
        "session_secret",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("rtsp_url")
    @classmethod
    def _validate_rtsp_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        url = value.get_secret_value().strip()
        if not url:
            return None
        if not url.lower().startswith(("rtsp://", "rtsps://")):
            raise ValueError("RTSP URL must use the rtsp:// or rtsps:// scheme (go2rtc only)")
        return SecretStr(url)

    @field_validator("scan_region")
    @classmethod
    def _validate_scan_region(cls, value: str) -> str:
        ScanRegion.parse(value)
        return value.strip()

    @field_validator("scan_fps")
    @classmethod
    def _validate_fps(cls, value: float) -> float:
        if not 0 < value <= 30:
            raise ValueError("scan_fps must be greater than 0 and at most 30")
        return value

    @field_validator("scan_width", "scan_height")
    @classmethod
    def _validate_dimensions(cls, value: int) -> int:
        if not 0 < value <= 4096:
            raise ValueError("scan width/height must be between 1 and 4096 pixels")
        return value

    @field_validator("duplicate_suppression_seconds", "stale_frame_seconds")
    @classmethod
    def _validate_positive_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("timeout values must be positive")
        return value

    @field_validator(
        "stream_startup_timeout_seconds",
        "stream_stall_timeout_seconds",
        "reconnect_min_seconds",
        "reconnect_max_seconds",
        "healthy_stream_seconds",
    )
    @classmethod
    def _validate_positive_seconds(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("timeout values must be positive")
        return value

    @field_validator("frame_buffer_size")
    @classmethod
    def _validate_buffer_size(cls, value: int) -> int:
        if not 1 <= value <= 32:
            raise ValueError("frame_buffer_size must be between 1 and 32 frames")
        return value

    @field_validator("timezone")
    @classmethod
    def _validate_timezone(cls, value: str) -> str:
        cleaned = value.strip()
        try:
            ZoneInfo(cleaned)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("timezone must be a valid IANA timezone name") from exc
        return cleaned

    @field_validator("access_point")
    @classmethod
    def _validate_access_point(cls, value: str) -> str:
        cleaned = value.strip()
        if _ACCESS_POINT_RE.fullmatch(cleaned) is None:
            raise ValueError("access_point must be 1-64 chars of letters, digits, '.', '_' or '-'")
        return cleaned

    @field_validator("audit_retention_days")
    @classmethod
    def _validate_audit_retention(cls, value: int) -> int:
        if not 1 <= value <= 3650:
            raise ValueError("audit_retention_days must be between 1 and 3650")
        return value

    @field_validator("ffmpeg_hwaccel")
    @classmethod
    def _validate_hwaccel(cls, value: str) -> str:
        cleaned = value.strip()
        if not _HWACCEL_RE.fullmatch(cleaned):
            raise ValueError("ffmpeg_hwaccel must be a simple FFmpeg hwaccel name")
        return cleaned

    @field_validator("ha_url", "oidc_issuer", "oidc_redirect_uri")
    @classmethod
    def _validate_optional_url(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned and not cleaned.lower().startswith(("http://", "https://")):
            raise ValueError("URL must use http:// or https://")
        return cleaned

    @field_validator("gate_controller")
    @classmethod
    def _validate_gate_controller(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned not in _GATE_CONTROLLERS:
            raise ValueError("gate_controller must be 'mock' or 'home_assistant'")
        return cleaned

    @field_validator(
        "ha_timeout_seconds",
        "gate_confirmation_timeout_seconds",
        "gate_confirmation_poll_seconds",
        "mqtt_publish_interval_seconds",
        "oidc_timeout_seconds",
    )
    @classmethod
    def _validate_positive_latency(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("timeout and interval values must be positive")
        return value

    @field_validator("gate_confirmation_poll_seconds")
    @classmethod
    def _validate_poll_interval(cls, value: float) -> float:
        if value <= 0 or value > 10:
            raise ValueError("gate_confirmation_poll_seconds must be between 0 and 10")
        return value

    @field_validator("mqtt_port")
    @classmethod
    def _validate_mqtt_port(cls, value: int) -> int:
        if not 1 <= value <= 65535:
            raise ValueError("mqtt_port must be between 1 and 65535")
        return value

    @field_validator("mqtt_discovery_prefix", "mqtt_topic_prefix")
    @classmethod
    def _validate_mqtt_prefix(cls, value: str) -> str:
        cleaned = value.strip().strip("/")
        if not _MQTT_TOPIC_PREFIX_RE.fullmatch(cleaned):
            raise ValueError("MQTT prefixes must contain safe topic characters without wildcards")
        return cleaned

    @field_validator("mqtt_client_id")
    @classmethod
    def _validate_mqtt_client_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _MQTT_TOPIC_PART_RE.fullmatch(cleaned):
            raise ValueError("mqtt_client_id must be a safe non-empty identifier")
        return cleaned

    @field_validator("oidc_scopes")
    @classmethod
    def _validate_oidc_scopes(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("oidc_scopes must not be empty")
        return cleaned

    @field_validator("oidc_admin_group")
    @classmethod
    def _validate_admin_group(cls, value: str) -> str:
        return value.strip()

    @field_validator("session_secret")
    @classmethod
    def _validate_session_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        secret = value.get_secret_value()
        if len(secret) < 32:
            raise ValueError("session_secret must be at least 32 characters")
        return value

    @field_validator("session_cookie_name")
    @classmethod
    def _validate_session_cookie_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _MQTT_TOPIC_PART_RE.fullmatch(cleaned):
            raise ValueError("session_cookie_name must be a safe cookie name")
        return cleaned

    @field_validator("session_max_age_seconds")
    @classmethod
    def _validate_session_max_age(cls, value: int) -> int:
        if not 60 <= value <= 86400 * 30:
            raise ValueError("session_max_age_seconds must be between 60 and 30 days")
        return value

    @model_validator(mode="after")
    def _validate_relationships(self) -> Settings:
        if self.reconnect_max_seconds < self.reconnect_min_seconds:
            raise ValueError("reconnect_max_seconds must be >= reconnect_min_seconds")
        if self.gate_confirmation_poll_seconds > self.gate_confirmation_timeout_seconds:
            raise ValueError(
                "gate_confirmation_poll_seconds must be <= gate_confirmation_timeout_seconds"
            )
        return self

    @property
    def scan_region_value(self) -> ScanRegion | None:
        return ScanRegion.parse(self.scan_region)

    @property
    def rtsp_url_value(self) -> str | None:
        if self.rtsp_url is None:
            return None
        value = self.rtsp_url.get_secret_value().strip()
        return value or None

    @property
    def scanner_lock_file(self) -> Path:
        return self.database_path.parent / "scanner.lock"

    @property
    def oidc_configured(self) -> bool:
        return bool(
            self.auth_mode == "oidc"
            and self.oidc_issuer
            and self.oidc_client_id
            and self.oidc_client_secret is not None
            and self.oidc_redirect_uri
            and self.oidc_admin_group
            and self.session_secret is not None
        )

    @property
    def mqtt_configured(self) -> bool:
        return bool(self.mqtt_host.strip())
