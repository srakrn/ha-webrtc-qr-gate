from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from schimudtaccess.config import Settings
from schimudtaccess.runtime import RuntimeState, system_resources
from schimudtaccess.scanner.lock import ScannerLock
from schimudtaccess.supervisor import ScannerSupervisor


class FakeWorker:
    def __init__(self, started: object, stop_seen: object) -> None:
        self._started = started
        self._stop_seen = stop_seen

    def run(self, stop_event: object = None, max_seconds: object = None) -> None:
        import threading

        assert isinstance(stop_event, threading.Event)
        self._started.set()  # type: ignore[attr-defined]
        stop_event.wait(timeout=5.0)
        self._stop_seen.set()  # type: ignore[attr-defined]


def supervisor_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_path": tmp_path / "state.db",
        "rtsp_url": "rtsp://10.1.2.96:8554/tapo_d235_sd",
        "dry_run": True,
        "scanner_enabled": False,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_runtime_state_tracks_scanner_and_access_counters() -> None:
    from schimudtaccess.credentials import AuditSummary

    wall = [datetime(2026, 12, 23, 9, 0, tzinfo=UTC)]
    monotonic = [100.0]
    runtime = RuntimeState(clock=lambda: wall[0], monotonic=lambda: monotonic[0])
    runtime.initialise_from_summary(
        AuditSummary(
            total_authorised=2,
            total_denied=1,
            last_authorised_at=wall[0],
            last_denied_at=wall[0],
        )
    )
    runtime.set_scanner_state(enabled=True, running=True)
    runtime.record_worker_session_started()
    runtime.record_worker_frame()
    monotonic[0] += 0.5
    runtime.record_worker_frame()
    monotonic[0] += 0.5
    runtime.record_worker_frame()
    runtime.record_worker_candidate()
    runtime.record_authorised(wall[0])
    runtime.record_denied(wall[0])
    runtime.record_gate_confirmed(wall[0])
    runtime.set_ha_connected(True)

    snapshot = runtime.snapshot()
    assert snapshot.scanner_enabled is True
    assert snapshot.scanner_running is True
    assert snapshot.scanner_available is True
    assert snapshot.camera_stream_available is True
    assert snapshot.scanner_fps == 2.0
    assert snapshot.last_scan_at == wall[0]
    assert snapshot.total_successful_accesses == 3
    assert snapshot.total_denied_accesses == 2
    assert snapshot.last_gate_confirmed_at == wall[0]
    assert snapshot.ha_connected is True
    assert snapshot.service_healthy is True

    runtime.record_worker_session_ended()
    runtime.set_scanner_state(enabled=False, running=False)
    ended = runtime.snapshot()
    assert ended.camera_stream_available is False
    assert ended.scanner_fps == 0.0
    assert ended.scanner_running is False
    resources = system_resources()
    assert resources["process_max_rss_mib"] >= 0


def test_supervisor_enable_and_disable_with_fake_worker(tmp_path: Path) -> None:
    import threading

    settings = supervisor_settings(tmp_path)
    runtime = RuntimeState()
    started = threading.Event()
    stop_seen = threading.Event()

    def factory(
        _settings: Settings, _controller: object, _runtime: RuntimeState, _stop_event: object
    ) -> FakeWorker:
        return FakeWorker(started, stop_seen)

    supervisor = ScannerSupervisor(
        settings=settings,
        access_controller=object(),  # type: ignore[arg-type]
        runtime=runtime,
        worker_factory=factory,  # type: ignore[arg-type]
    )
    assert supervisor.enable() is True
    assert started.wait(timeout=2.0)
    assert supervisor.running is True
    snapshot = runtime.snapshot()
    assert snapshot.scanner_enabled is True
    assert snapshot.scanner_running is True
    assert settings.scanner_lock_file.exists()

    supervisor.disable()
    assert stop_seen.wait(timeout=2.0)
    assert supervisor.running is False
    stopped = runtime.snapshot()
    assert stopped.scanner_enabled is False
    assert stopped.scanner_running is False
    lock = ScannerLock(settings.scanner_lock_file)
    lock.acquire()
    lock.release()


def test_supervisor_reports_stop_pending_until_worker_exits(tmp_path: Path) -> None:
    import threading

    runtime = RuntimeState()
    worker_can_exit = threading.Event()

    class BusyWorker:
        def run(self, stop_event: threading.Event) -> None:
            worker_can_exit.wait(timeout=5.0)

    supervisor = ScannerSupervisor(
        settings=supervisor_settings(tmp_path),
        access_controller=object(),  # type: ignore[arg-type]
        runtime=runtime,
        worker_factory=lambda *_: BusyWorker(),
    )

    assert supervisor.enable()
    try:
        assert not supervisor.disable(timeout=0)
        assert not supervisor.enable()
        assert runtime.snapshot().scanner_running
        assert not runtime.snapshot().scanner_enabled
    finally:
        worker_can_exit.set()
        assert supervisor.disable()
    assert not runtime.snapshot().scanner_running


def test_supervisor_fails_when_url_missing_or_lock_conflict(tmp_path: Path) -> None:
    runtime = RuntimeState()
    missing_url = ScannerSupervisor(
        settings=supervisor_settings(tmp_path, rtsp_url=None),
        access_controller=object(),  # type: ignore[arg-type]
        runtime=runtime,
        worker_factory=lambda *_: FakeWorker(object(), object()),  # type: ignore[arg-type]
    )
    assert missing_url.enable() is False
    assert runtime.snapshot().scanner_running is False

    settings = supervisor_settings(tmp_path)
    lock = ScannerLock(settings.scanner_lock_file)
    lock.acquire()
    try:
        conflict = ScannerSupervisor(
            settings=settings,
            access_controller=object(),  # type: ignore[arg-type]
            runtime=runtime,
            worker_factory=lambda *_: FakeWorker(object(), object()),  # type: ignore[arg-type]
        )
        assert conflict.enable() is False
        assert runtime.snapshot().scanner_running is False
    finally:
        lock.release()
