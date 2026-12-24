from __future__ import annotations

import threading
import time
from collections.abc import Callable

import numpy as np
import pytest

from schimudtaccess.config import Settings
from schimudtaccess.scanner.buffer import FrameBuffer
from schimudtaccess.scanner.detector import (
    CredentialCandidate,
    FrameDetections,
    GenericQrCandidate,
    token_hash,
)
from schimudtaccess.scanner.ffmpeg import StreamSession
from schimudtaccess.scanner.worker import ScannerWorker, WorkerStats

TOKEN_A = "A" * 32
TOKEN_B = "B" * 32
CANDIDATE_A = CredentialCandidate(token_hash=token_hash(TOKEN_A))
CANDIDATE_B = CredentialCandidate(token_hash=token_hash(TOKEN_B))


def make_settings(**values: object) -> Settings:
    defaults: dict[str, object] = {
        "rtsp_url": "rtsp://10.1.2.96:8554/tapo_d235_sd",
        "dry_run": True,
        "frame_buffer_size": 16,
        "duplicate_suppression_seconds": 5.0,
        "stream_startup_timeout_seconds": 5.0,
        "stream_stall_timeout_seconds": 1.0,
        "reconnect_min_seconds": 0.001,
        "reconnect_max_seconds": 0.001,
        "healthy_stream_seconds": 10.0,
        "stale_frame_seconds": 1.0,
    }
    defaults.update(values)
    return Settings(_env_file=None, **defaults)


class IndexedDetector:
    def __init__(self, detections: dict[int, FrameDetections]) -> None:
        self._detections = detections

    def detect(self, image: np.ndarray) -> FrameDetections:
        return self._detections.get(int(image[0, 0]), FrameDetections((), 0))


class FakeSession(StreamSession):
    def __init__(
        self,
        buffer: FrameBuffer,
        publish: Callable[[FrameBuffer], None] | None = None,
        *,
        close_callback: Callable[[], None] | None = None,
        ended: bool = True,
        registry: FakeRegistry | None = None,
    ) -> None:
        self._buffer = buffer
        self._publish = publish
        self._close_callback = close_callback
        self._ended = ended
        self._registry = registry
        self.closed = False

    def start(self) -> None:
        if self._registry is not None:
            self._registry.started(self)
        if self._publish is not None:
            self._publish(self._buffer)

    def has_ended(self) -> bool:
        return self._ended

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self._registry is not None:
            self._registry.session_closed(self)
        if self._close_callback is not None:
            self._close_callback()


class FakeRegistry:
    def __init__(self) -> None:
        self.active = 0
        self.max_active = 0
        self.sessions: list[FakeSession] = []
        self.closed_count = 0

    def started(self, session: FakeSession) -> None:
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        self.sessions.append(session)

    def session_closed(self, session: FakeSession) -> None:
        self.active -= 1
        self.closed_count += 1


class FakeClock:
    def __init__(self, value: float = 100.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


def frames_with_indexes(indexes: list[int]) -> Callable[[FrameBuffer], None]:
    def publish(buffer: FrameBuffer) -> None:
        for sequence, index in enumerate(indexes):
            buffer.publish(np.full((2, 2), index, dtype=np.uint8), sequence)

    return publish


def run_single_session(
    detections: dict[int, FrameDetections],
    frames: list[int],
    *,
    sink: Callable[[CredentialCandidate], None] | None = None,
    generic_sink: Callable[[GenericQrCandidate], None] | None = None,
    generic_emitted: list[str] | None = None,
    settings: Settings | None = None,
    observer: object | None = None,
) -> tuple[WorkerStats, list[str]]:
    emitted: list[str] = []
    stop_event = threading.Event()
    settings = settings or make_settings()
    registry = FakeRegistry()

    def handler(candidate: CredentialCandidate) -> None:
        if sink is not None:
            sink(candidate)
        emitted.append(candidate.token_hash)

    def generic_handler(generic: GenericQrCandidate) -> None:
        if generic_sink is not None:
            generic_sink(generic)
        if generic_emitted is not None:
            generic_emitted.append(generic.content_hash)

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        return FakeSession(
            buffer,
            frames_with_indexes(frames),
            close_callback=stop_event.set,
            registry=registry,
        )

    worker = ScannerWorker(
        settings,
        handler,
        generic_handler=generic_handler,
        session_factory=factory,
        detector=IndexedDetector(detections),
        observer=observer,  # type: ignore[arg-type]
    )
    stats = worker.run(stop_event=stop_event)
    assert registry.active == 0
    return stats, emitted


def test_worker_detects_candidates_and_suppresses_duplicates() -> None:
    detections = {
        0: FrameDetections((CANDIDATE_A,), 0),
        1: FrameDetections((CANDIDATE_A,), 0),
        2: FrameDetections((CANDIDATE_B,), 0),
        3: FrameDetections((), 2),
    }

    stats, emitted = run_single_session(detections, [0, 1, 2, 3])

    assert emitted == [CANDIDATE_A.token_hash, CANDIDATE_B.token_hash]
    assert stats.frames_received == 4
    assert stats.frames_scanned == 4
    assert stats.candidates_emitted == 2
    assert stats.duplicates_suppressed == 1
    assert stats.unrelated_qr_ignored == 2


def test_worker_deduplicates_generic_qr_notifications() -> None:
    generic = GenericQrCandidate(content_hash="a" * 64)
    detections = {
        0: FrameDetections((), 1, (generic,)),
        1: FrameDetections((), 1, (generic,)),
        2: FrameDetections((), 0),
    }
    emitted_generic: list[str] = []

    stats, emitted = run_single_session(detections, [0, 1, 2], generic_emitted=emitted_generic)

    assert emitted == []
    assert emitted_generic == [generic.content_hash]
    assert stats.unrelated_qr_ignored == 2
    assert stats.generic_qr_emitted == 1
    assert stats.generic_qr_duplicates_suppressed == 1
    assert stats.generic_qr_handler_errors == 0
    assert stats.candidates_emitted == 0


def test_worker_generic_qr_handler_error_is_counted_and_does_not_crash() -> None:
    def failing_generic_handler(candidate: GenericQrCandidate) -> None:
        raise RuntimeError("notification failed")

    generic = GenericQrCandidate(content_hash="b" * 64)
    stats, emitted = run_single_session(
        {0: FrameDetections((), 1, (generic,))},
        [0],
        generic_sink=failing_generic_handler,
    )

    assert emitted == []
    assert stats.generic_qr_handler_errors == 1
    assert stats.generic_qr_emitted == 0


@pytest.mark.parametrize("same_code", [False, True])
def test_worker_reconnects_without_overlapping_sessions(same_code: bool) -> None:
    registry = FakeRegistry()
    stop_event = threading.Event()
    clock = FakeClock()
    emitted: list[str] = []
    second_candidate = CANDIDATE_A if same_code else CANDIDATE_B
    detections = {
        0: FrameDetections((CANDIDATE_A,), 0),
        1: FrameDetections((second_candidate,), 0),
    }
    session_index = [0]

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        index = session_index[0]
        session_index[0] += 1

        def close_callback() -> None:
            if index == 0:
                clock.value += 10.0
            else:
                stop_event.set()

        return FakeSession(
            buffer,
            frames_with_indexes([index]),
            close_callback=close_callback,
            registry=registry,
        )

    worker = ScannerWorker(
        make_settings(),
        lambda candidate: emitted.append(candidate.token_hash),
        session_factory=factory,
        detector=IndexedDetector(detections),
        clock=clock,
    )
    stats = worker.run(stop_event=stop_event)

    assert emitted == (
        [CANDIDATE_A.token_hash] if same_code else [CANDIDATE_A.token_hash, CANDIDATE_B.token_hash]
    )
    assert stats.stream_sessions == 2
    assert stats.reconnects == 1
    assert stats.frames_scanned == 2
    assert registry.max_active == 1
    assert registry.closed_count == 2
    assert registry.active == 0


def test_worker_drops_stale_frames() -> None:
    clock = FakeClock(100.0)
    stop_event = threading.Event()
    registry = FakeRegistry()

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        def publish(buffer: FrameBuffer) -> None:
            buffer.publish(np.zeros((2, 2), dtype=np.uint8), 0)
            clock.value += 2.0

        return FakeSession(
            buffer,
            publish,
            close_callback=stop_event.set,
            registry=registry,
        )

    worker = ScannerWorker(
        make_settings(stream_startup_timeout_seconds=100.0),
        lambda candidate: pytest.fail("stale frame should not be scanned"),
        session_factory=factory,
        detector=IndexedDetector({}),
        clock=clock,
    )
    stats = worker.run(stop_event=stop_event, max_seconds=50.0)

    assert stats.frames_received == 1
    assert stats.frames_dropped_stale == 1
    assert stats.frames_scanned == 0


def test_worker_handler_error_is_counted_and_does_not_crash() -> None:
    def failing_handler(candidate: CredentialCandidate) -> None:
        raise RuntimeError("handler failure")

    detections = {0: FrameDetections((CANDIDATE_A,), 0)}

    stats, _ = run_single_session(detections, [0], sink=failing_handler)

    assert stats.frames_scanned == 1
    assert stats.handler_errors == 1
    assert stats.candidates_emitted == 0


def test_worker_counts_detector_errors_without_crashing() -> None:
    class FailingDetector:
        def detect(self, image: np.ndarray) -> FrameDetections:
            raise RuntimeError("detector failed")

    stop_event = threading.Event()
    registry = FakeRegistry()

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        return FakeSession(
            buffer,
            frames_with_indexes([0]),
            close_callback=stop_event.set,
            registry=registry,
        )

    worker = ScannerWorker(
        make_settings(),
        lambda candidate: pytest.fail("no candidate expected"),
        session_factory=factory,
        detector=FailingDetector(),
    )
    stats = worker.run(stop_event=stop_event)

    assert stats.frames_scanned == 1
    assert stats.scan_errors == 1
    assert stats.candidates_emitted == 0


def test_worker_stops_at_duration_when_stream_has_no_frames() -> None:
    registry = FakeRegistry()
    stop_event = threading.Event()
    settings = make_settings(stream_startup_timeout_seconds=45.0)

    def factory(_settings: Settings, buffer: FrameBuffer) -> StreamSession:
        return FakeSession(buffer, ended=False, registry=registry)

    worker = ScannerWorker(
        settings,
        lambda candidate: None,
        session_factory=factory,
        detector=IndexedDetector({}),
    )
    started = time.monotonic()
    stats = worker.run(stop_event=stop_event, max_seconds=0.05)
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    assert stats.stream_sessions == 1
    assert stats.frames_scanned == 0
    assert registry.active == 0


def test_worker_start_failure_is_caught_and_retried() -> None:
    attempts = [0]
    stop_event = threading.Event()

    class FailingSession(StreamSession):
        def start(self) -> None:
            attempts[0] += 1
            if attempts[0] >= 2:
                stop_event.set()
            raise OSError("cannot spawn")

        def has_ended(self) -> bool:
            return True

        def close(self) -> None:
            return None

    worker = ScannerWorker(
        make_settings(),
        lambda candidate: None,
        session_factory=lambda _settings, _buffer: FailingSession(),
        detector=IndexedDetector({}),
    )
    stats = worker.run(stop_event=stop_event)

    assert attempts[0] == 2
    assert stats.stream_sessions == 2
    assert stats.reconnects == 1


def test_worker_requires_rtsp_url() -> None:
    with pytest.raises(ValueError):
        ScannerWorker(Settings(_env_file=None, rtsp_url=None), lambda candidate: None)


def test_worker_notifies_observer_of_lifecycle_and_candidates() -> None:
    events: list[str] = []

    class Observer:
        def record_worker_session_started(self) -> None:
            events.append("session_started")

        def record_worker_session_ended(self) -> None:
            events.append("session_ended")

        def record_worker_frame(self) -> None:
            events.append("frame")

        def record_worker_candidate(self) -> None:
            events.append("candidate")

    run_single_session(
        {0: FrameDetections((CANDIDATE_A,), 0)},
        [0],
        observer=Observer(),
    )

    assert events == ["session_started", "frame", "candidate", "session_ended"]


def test_worker_ignores_observer_errors() -> None:
    class BrokenObserver:
        def record_worker_session_started(self) -> None:
            raise RuntimeError("observer failed")

        def record_worker_session_ended(self) -> None:
            raise RuntimeError("observer failed")

        def record_worker_frame(self) -> None:
            raise RuntimeError("observer failed")

        def record_worker_candidate(self) -> None:
            raise RuntimeError("observer failed")

    stats, emitted = run_single_session(
        {0: FrameDetections((CANDIDATE_A,), 0)},
        [0],
        observer=BrokenObserver(),
    )
    assert stats.frames_scanned == 1
    assert len(emitted) == 1
    assert stats.handler_errors == 0
