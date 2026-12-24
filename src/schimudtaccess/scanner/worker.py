"""Configurable scanning worker: ingest frames, detect QR candidates, suppress duplicates."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import numpy as np

from schimudtaccess.config import Settings
from schimudtaccess.scanner.buffer import FrameBuffer
from schimudtaccess.scanner.dedup import DuplicateSuppressor
from schimudtaccess.scanner.detector import (
    CredentialCandidate,
    FrameDetections,
    GenericQrCandidate,
    QrDetector,
)
from schimudtaccess.scanner.ffmpeg import (
    SessionFactory,
    default_session_factory,
)

logger = logging.getLogger(__name__)


class Detector(Protocol):
    def detect(self, image: np.ndarray) -> FrameDetections: ...


class WorkerObserver(Protocol):
    def record_worker_session_started(self) -> None: ...

    def record_worker_session_ended(self) -> None: ...

    def record_worker_frame(self) -> None: ...

    def record_worker_candidate(self) -> None: ...


CandidateHandler = Callable[[CredentialCandidate], None]
GenericQrHandler = Callable[[GenericQrCandidate], None]


@dataclass
class WorkerStats:
    started_at: float = 0.0
    finished_at: float = 0.0
    stream_sessions: int = 0
    reconnects: int = 0
    frames_received: int = 0
    frames_dropped_buffered: int = 0
    frames_dropped_stale: int = 0
    frames_scanned: int = 0
    scan_errors: int = 0
    unrelated_qr_ignored: int = 0
    generic_qr_emitted: int = 0
    generic_qr_duplicates_suppressed: int = 0
    generic_qr_handler_errors: int = 0
    duplicates_suppressed: int = 0
    candidates_emitted: int = 0
    handler_errors: int = 0
    detection_seconds: float = 0.0
    last_frame_at: float = 0.0
    last_candidate_at: float = 0.0

    @property
    def elapsed_seconds(self) -> float:
        if self.finished_at <= self.started_at:
            return 0.0
        return self.finished_at - self.started_at

    @property
    def average_fps(self) -> float:
        elapsed = self.elapsed_seconds
        return self.frames_scanned / elapsed if elapsed > 0 else 0.0

    @property
    def average_detection_ms(self) -> float:
        if self.frames_scanned == 0:
            return 0.0
        return self.detection_seconds * 1000.0 / self.frames_scanned


class ScannerWorker:
    """Synchronous worker loop; run it in a thread or from the scanner CLI."""

    def __init__(
        self,
        settings: Settings,
        handler: CandidateHandler,
        *,
        generic_handler: GenericQrHandler | None = None,
        session_factory: SessionFactory = default_session_factory,
        detector: Detector | None = None,
        clock: Callable[[], float] = time.monotonic,
        observer: WorkerObserver | None = None,
    ) -> None:
        if not settings.rtsp_url_value:
            raise ValueError("SCHIMUDTACCESS_RTSP_URL is required to run the scanner")
        self._settings = settings
        self._handler = handler
        self._generic_handler = generic_handler
        self._session_factory = session_factory
        self._detector = detector or QrDetector()
        self._clock = clock
        self._observer = observer
        self._suppressor = DuplicateSuppressor(settings.duplicate_suppression_seconds)
        self._generic_suppressor = DuplicateSuppressor(settings.duplicate_suppression_seconds)

    def _interrupt_observations(self) -> None:
        self._suppressor.interrupt_observations()
        self._generic_suppressor.interrupt_observations()

    def _notify(self, method: str) -> None:
        observer = self._observer
        if observer is None:
            return
        try:
            getattr(observer, method)()
        except Exception:
            logger.debug("scanner observer callback failed", exc_info=True)

    def run(
        self,
        stop_event: threading.Event | None = None,
        max_seconds: float | None = None,
    ) -> WorkerStats:
        stop = stop_event or threading.Event()
        settings = self._settings
        clock = self._clock
        stats = WorkerStats(started_at=clock())
        deadline = stats.started_at + max_seconds if max_seconds is not None else None
        backoff = settings.reconnect_min_seconds
        max_observation_gap = max(2.0 / settings.scan_fps, settings.stale_frame_seconds)

        try:
            while not stop.is_set() and not self._expired(clock(), deadline):
                buffer = FrameBuffer(settings.frame_buffer_size, clock=clock)
                session = self._session_factory(settings, buffer)
                stats.stream_sessions += 1
                if stats.stream_sessions > 1:
                    stats.reconnects += 1
                session_started = clock()
                last_frame_at: float | None = None
                frames_this_session = 0
                reason = "stopped"
                session_started_ok = False
                try:
                    try:
                        session.start()
                        session_started_ok = True
                        logger.info("scanner stream session started")
                        self._notify("record_worker_session_started")
                    except Exception as exc:
                        reason = f"start failed ({type(exc).__name__})"
                        logger.warning(
                            "scanner failed to start stream session: %s", type(exc).__name__
                        )

                    if session_started_ok:
                        while not stop.is_set() and not self._expired(clock(), deadline):
                            now = clock()
                            ended = session.has_ended()
                            if last_frame_at is None:
                                if now - session_started > settings.stream_startup_timeout_seconds:
                                    reason = "startup timeout"
                                    break
                            elif now - last_frame_at > settings.stream_stall_timeout_seconds:
                                reason = "stalled stream"
                                break

                            wait_seconds = 0.0 if ended else self._poll_timeout(now, deadline)
                            frame = buffer.get(timeout=wait_seconds)
                            if frame is None:
                                if ended:
                                    reason = "stream ended"
                                    break
                                continue

                            now = clock()
                            if now - frame.received_at > settings.stale_frame_seconds:
                                stats.frames_dropped_stale += 1
                                self._interrupt_observations()
                                continue

                            if (
                                last_frame_at is not None
                                and now - last_frame_at > max_observation_gap
                            ):
                                self._interrupt_observations()
                            last_frame_at = now
                            stats.last_frame_at = now
                            frames_this_session += 1
                            stats.frames_scanned += 1
                            self._notify("record_worker_frame")
                            self._scan_frame(frame.image, now, stats)
                finally:
                    self._interrupt_observations()
                    session.close()
                    self._notify("record_worker_session_ended")
                    summary = session.exit_summary() if session_started_ok else ""
                    stats.frames_received += buffer.published
                    stats.frames_dropped_buffered += buffer.dropped
                    if (
                        session_started_ok
                        and not self._expired(clock(), deadline)
                        and not stop.is_set()
                    ):
                        logger.warning(
                            "scanner stream session ended reason=%s frames=%d %s",
                            reason,
                            frames_this_session,
                            summary,
                        )

                if stop.is_set() or self._expired(clock(), deadline):
                    break

                healthy = (
                    frames_this_session > 0
                    and clock() - session_started >= settings.healthy_stream_seconds
                )
                if healthy:
                    backoff = settings.reconnect_min_seconds
                delay = backoff
                if not healthy:
                    backoff = min(backoff * 2.0, settings.reconnect_max_seconds)
                self._sleep(stop, delay, deadline, clock)
        finally:
            stats.finished_at = clock()
        return stats

    def _scan_frame(self, image: np.ndarray, now: float, stats: WorkerStats) -> None:
        start = time.perf_counter()
        try:
            detections = self._detector.detect(image)
        except Exception as exc:
            stats.scan_errors += 1
            self._interrupt_observations()
            logger.warning("QR detection failed: %s", type(exc).__name__)
            return
        stats.detection_seconds += time.perf_counter() - start
        stats.unrelated_qr_ignored += detections.unrelated_qr_count

        by_hash = {candidate.token_hash: candidate for candidate in detections.candidates}
        visible = tuple(by_hash.keys())
        emitted = self._suppressor.filter(now, visible)
        stats.duplicates_suppressed += len(visible) - len(emitted)
        for token_hash in emitted:
            candidate = by_hash[token_hash]
            try:
                self._handler(candidate)
            except Exception:
                stats.handler_errors += 1
                logger.exception("scanner candidate handler failed")
            else:
                stats.candidates_emitted += 1
                stats.last_candidate_at = now
                self._notify("record_worker_candidate")

        generic_by_hash = {qr.content_hash: qr for qr in detections.generic_qrs}
        generic_visible = tuple(generic_by_hash.keys())
        emitted_generic = self._generic_suppressor.filter(now, generic_visible)
        stats.generic_qr_duplicates_suppressed += len(generic_visible) - len(emitted_generic)
        if self._generic_handler is None:
            return
        for content_hash in emitted_generic:
            generic = generic_by_hash[content_hash]
            try:
                self._generic_handler(generic)
            except Exception:
                stats.generic_qr_handler_errors += 1
                logger.exception("generic QR handler failed")
            else:
                stats.generic_qr_emitted += 1

    def _poll_timeout(self, now: float, deadline: float | None) -> float:
        timeout = 0.1
        if deadline is not None:
            remaining = deadline - now
            if remaining <= 0:
                return 0.0
            timeout = min(timeout, remaining)
        return timeout

    def _sleep(
        self,
        stop: threading.Event,
        seconds: float,
        deadline: float | None,
        clock: Callable[[], float],
    ) -> None:
        wait_seconds = seconds
        if deadline is not None:
            remaining = deadline - clock()
            if remaining <= 0:
                return
            wait_seconds = min(wait_seconds, remaining)
        if wait_seconds > 0:
            stop.wait(wait_seconds)

    @staticmethod
    def _expired(now: float, deadline: float | None) -> bool:
        return deadline is not None and now >= deadline


def dry_run_handler(logger: logging.Logger) -> CandidateHandler:
    """Default Phase 1 handler: log a hashed fingerprint and never actuate."""

    def handle(candidate: CredentialCandidate) -> None:
        logger.info(
            "credential candidate detected fingerprint=%s (dry-run: no gate action)",
            candidate.fingerprint,
        )

    return handle


def dry_run_generic_handler(logger: logging.Logger) -> GenericQrHandler:
    """Log an unrelated QR fingerprint without dispatching any notification."""

    def handle(candidate: GenericQrCandidate) -> None:
        logger.info(
            "generic QR detected fingerprint=%s (dry-run: no notification dispatched)",
            candidate.fingerprint,
        )

    return handle
