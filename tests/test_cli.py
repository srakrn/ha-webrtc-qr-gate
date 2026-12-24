from __future__ import annotations

import json
import threading
from collections.abc import Callable
from typing import Any

import numpy as np
import pytest

from schimudtaccess.config import Settings
from schimudtaccess.scanner.buffer import FrameBuffer
from schimudtaccess.scanner.cli import run_cli
from schimudtaccess.scanner.detector import token_hash
from schimudtaccess.scanner.ffmpeg import StreamSession
from schimudtaccess.scanner.lock import ScannerLock
from test_detector import VALID_TOKEN, make_qr_frame


class OneFrameSession(StreamSession):
    def __init__(
        self,
        buffer: FrameBuffer,
        image: np.ndarray,
        close_callback: Callable[[], None],
    ) -> None:
        self._buffer = buffer
        self._image = image
        self._close_callback = close_callback
        self._ended = False

    def start(self) -> None:
        self._buffer.publish(self._image, 1)
        self._ended = True

    def has_ended(self) -> bool:
        return self._ended

    def close(self) -> None:
        self._close_callback()


def make_settings(tmp_path: Any, **values: object) -> Settings:
    defaults: dict[str, object] = {
        "rtsp_url": "rtsp://10.1.2.96:8554/tapo_d235_sd",
        "dry_run": True,
        "database_path": tmp_path / "schimudtaccess.db",
        "duplicate_suppression_seconds": 5.0,
    }
    defaults.update(values)
    return Settings(_env_file=None, **defaults)


def test_run_cli_reports_detection_without_logging_raw_token(
    tmp_path: Any, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    image = make_qr_frame(f"schimudtaccess:v1:{VALID_TOKEN}")
    stop_event = threading.Event()

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        return OneFrameSession(buffer, image, stop_event.set)

    settings = make_settings(tmp_path)
    caplog.set_level("INFO")
    result = run_cli(
        settings,
        duration=None,
        json_output=True,
        session_factory=factory,
        stop_event=stop_event,
    )

    output = capsys.readouterr().out
    payload = json.loads(output)
    assert result == 0
    assert payload["stats"]["frames_scanned"] == 1
    assert payload["stats"]["candidates_emitted"] == 1
    assert payload["resources"]["wall_seconds"] >= 0
    assert "cpu_percent_one_core" in payload["resources"]
    assert VALID_TOKEN not in output
    assert VALID_TOKEN not in caplog.text
    assert token_hash(VALID_TOKEN)[:12] in caplog.text


def test_run_cli_logs_generic_qr_fingerprint_without_content(
    tmp_path: Any, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    payload = "https://example.com/some-qr"
    image = make_qr_frame(payload)
    stop_event = threading.Event()

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        return OneFrameSession(buffer, image, stop_event.set)

    settings = make_settings(tmp_path)
    caplog.set_level("INFO")
    result = run_cli(
        settings,
        duration=None,
        json_output=True,
        session_factory=factory,
        stop_event=stop_event,
    )

    output = capsys.readouterr().out
    stats = json.loads(output)["stats"]
    assert result == 0
    assert stats["unrelated_qr_ignored"] == 1
    assert stats["generic_qr_emitted"] == 1
    assert stats["candidates_emitted"] == 0
    assert payload not in output
    assert payload not in caplog.text
    assert "generic QR detected" in caplog.text
    assert "dry-run: no notification dispatched" in caplog.text


def test_run_cli_rejects_missing_url(tmp_path: Any) -> None:
    settings = Settings(
        _env_file=None,
        rtsp_url=None,
        database_path=tmp_path / "missing.db",
    )

    assert run_cli(settings, duration=None, json_output=True) == 2


def test_run_cli_refuses_non_dry_run(tmp_path: Any) -> None:
    settings = make_settings(tmp_path, dry_run=False)

    assert run_cli(settings, duration=None, json_output=True) == 2


def test_run_cli_reports_lock_conflict(tmp_path: Any) -> None:
    settings = make_settings(tmp_path)
    lock = ScannerLock(settings.scanner_lock_file)
    lock.acquire()
    try:
        result = run_cli(settings, duration=None, json_output=True)
    finally:
        lock.release()

    assert result == 3
