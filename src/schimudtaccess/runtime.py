"""Thread-safe runtime status shared by scanner, access controller and UI/MQTT."""

from __future__ import annotations

import os
import resource
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from schimudtaccess.credentials import AuditSummary
from schimudtaccess.timeutils import utc_now


@dataclass(frozen=True, slots=True)
class RuntimeSnapshot:
    scanner_enabled: bool
    scanner_running: bool
    scanner_available: bool
    camera_stream_available: bool
    scanner_fps: float
    last_scan_at: datetime | None
    last_authorised_access_at: datetime | None
    last_denied_access_at: datetime | None
    total_successful_accesses: int
    total_denied_accesses: int
    last_action_at: datetime | None
    last_action_result: str | None
    ha_connected: bool | None
    service_healthy: bool


class RuntimeState:
    """In-memory runtime view; all mutable state is guarded by one lock."""

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        fps_window_seconds: float = 10.0,
    ) -> None:
        self._clock = clock
        self._monotonic = monotonic
        self._fps_window = fps_window_seconds
        self._lock = threading.RLock()
        self._scanner_enabled = False
        self._scanner_running = False
        self._camera_stream_available = False
        self._frame_times: deque[float] = deque()
        self._last_scan_at: datetime | None = None
        self._last_authorised_access_at: datetime | None = None
        self._last_denied_access_at: datetime | None = None
        self._total_successful_accesses = 0
        self._total_denied_accesses = 0
        self._last_action_at: datetime | None = None
        self._last_action_result: str | None = None
        self._ha_connected: bool | None = None
        self._service_healthy = True

    def initialise_from_summary(self, summary: AuditSummary) -> None:
        with self._lock:
            self._total_successful_accesses = summary.total_authorised
            self._total_denied_accesses = summary.total_denied
            self._last_authorised_access_at = summary.last_authorised_at
            self._last_denied_access_at = summary.last_denied_at

    def set_scanner_state(self, *, enabled: bool, running: bool) -> None:
        with self._lock:
            self._scanner_enabled = enabled
            self._scanner_running = running
            if not running:
                self._camera_stream_available = False
                self._frame_times.clear()

    def record_worker_session_started(self) -> None:
        with self._lock:
            self._camera_stream_available = True

    def record_worker_session_ended(self) -> None:
        with self._lock:
            self._camera_stream_available = False
            self._frame_times.clear()

    def record_worker_frame(self) -> None:
        now = self._monotonic()
        with self._lock:
            self._camera_stream_available = True
            self._frame_times.append(now)
            cutoff = now - self._fps_window
            while self._frame_times and self._frame_times[0] < cutoff:
                self._frame_times.popleft()

    def record_worker_candidate(self) -> None:
        with self._lock:
            self._last_scan_at = self._clock()

    def record_authorised(self, at: datetime) -> None:
        with self._lock:
            self._total_successful_accesses += 1
            self._last_authorised_access_at = at

    def record_denied(self, at: datetime) -> None:
        with self._lock:
            self._total_denied_accesses += 1
            self._last_denied_access_at = at

    def record_action(self, at: datetime, result: str | None) -> None:
        with self._lock:
            self._last_action_at = at
            self._last_action_result = result

    def set_ha_connected(self, connected: bool | None) -> None:
        with self._lock:
            self._ha_connected = connected

    def set_service_healthy(self, healthy: bool) -> None:
        with self._lock:
            self._service_healthy = healthy

    def snapshot(self) -> RuntimeSnapshot:
        with self._lock:
            fps = 0.0
            if len(self._frame_times) >= 2:
                span = self._frame_times[-1] - self._frame_times[0]
                if span > 0:
                    fps = (len(self._frame_times) - 1) / span
            return RuntimeSnapshot(
                scanner_enabled=self._scanner_enabled,
                scanner_running=self._scanner_running,
                scanner_available=self._scanner_running,
                camera_stream_available=self._camera_stream_available,
                scanner_fps=round(fps, 2),
                last_scan_at=self._last_scan_at,
                last_authorised_access_at=self._last_authorised_access_at,
                last_denied_access_at=self._last_denied_access_at,
                total_successful_accesses=self._total_successful_accesses,
                total_denied_accesses=self._total_denied_accesses,
                last_action_at=self._last_action_at,
                last_action_result=self._last_action_result,
                ha_connected=self._ha_connected,
                service_healthy=self._service_healthy,
            )


def _maxrss_mib(raw: float) -> float:
    # macOS reports bytes; Linux reports kibibytes.
    if sys.platform == "darwin":
        return raw / (1024.0 * 1024.0)
    return raw / 1024.0


def system_resources() -> dict[str, object]:
    """Best-effort, non-sensitive process/host resource snapshot for the dashboard."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    load: list[float] = []
    try:
        load = list(os.getloadavg())
    except (AttributeError, OSError):
        load = []
    return {
        "process_cpu_seconds": round(usage.ru_utime + usage.ru_stime, 3),
        "process_max_rss_mib": round(_maxrss_mib(float(usage.ru_maxrss)), 2),
        "host_load_1m": round(load[0], 2) if len(load) == 3 else None,
        "host_load_5m": round(load[1], 2) if len(load) == 3 else None,
        "host_load_15m": round(load[2], 2) if len(load) == 3 else None,
    }
