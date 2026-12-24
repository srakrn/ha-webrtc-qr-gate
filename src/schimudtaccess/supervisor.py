"""Owns the embedded scanner worker thread and its single-instance lock."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from schimudtaccess.access import AccessController
from schimudtaccess.config import Settings
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate
from schimudtaccess.scanner.lock import ScannerAlreadyRunningError, ScannerLock
from schimudtaccess.scanner.worker import ScannerWorker

logger = logging.getLogger(__name__)

WorkerFactory = Callable[[Settings, AccessController, RuntimeState], ScannerWorker]


def default_worker_factory(
    settings: Settings, access_controller: AccessController, runtime: RuntimeState
) -> ScannerWorker:
    def handle(candidate: CredentialCandidate) -> None:
        access_controller.handle_candidate(candidate)

    return ScannerWorker(
        settings,
        handle,
        observer=runtime,
    )


class ScannerSupervisor:
    """Starts, stops and tracks the embedded scanner without letting it crash the API."""

    def __init__(
        self,
        *,
        settings: Settings,
        access_controller: AccessController,
        runtime: RuntimeState,
        worker_factory: WorkerFactory = default_worker_factory,
    ) -> None:
        self._settings = settings
        self._access_controller = access_controller
        self._runtime = runtime
        self._worker_factory = worker_factory
        self._guard = threading.RLock()
        self._thread: threading.Thread | None = None
        self._lock: ScannerLock | None = None
        self._stop_event: threading.Event | None = None

    @property
    def running(self) -> bool:
        with self._guard:
            return self._thread is not None and self._thread.is_alive()

    def enable(self) -> bool:
        with self._guard:
            if self._thread is not None and self._thread.is_alive():
                return True
            if not self._settings.rtsp_url_value:
                logger.error("cannot enable scanner: SCHIMUDTACCESS_RTSP_URL is not configured")
                self._runtime.set_scanner_state(enabled=False, running=False)
                return False
            lock = ScannerLock(self._settings.scanner_lock_file)
            try:
                lock.acquire()
            except ScannerAlreadyRunningError:
                logger.error("cannot enable scanner: another scanner instance is running")
                self._runtime.set_scanner_state(enabled=False, running=False)
                return False
            try:
                worker = self._worker_factory(
                    self._settings, self._access_controller, self._runtime
                )
            except Exception:
                lock.release()
                logger.exception("cannot enable scanner: worker could not be created")
                self._runtime.set_scanner_state(enabled=False, running=False)
                return False
            stop_event = threading.Event()
            thread = threading.Thread(
                target=self._run_worker,
                args=(worker, lock, stop_event),
                name="scanner-worker",
                daemon=True,
            )
            self._lock = lock
            self._stop_event = stop_event
            self._thread = thread
            self._runtime.set_scanner_state(enabled=True, running=True)
            thread.start()
            return True

    def _run_worker(
        self,
        worker: ScannerWorker,
        lock: ScannerLock,
        stop_event: threading.Event,
    ) -> None:
        current = threading.current_thread()
        try:
            worker.run(stop_event=stop_event)
        except Exception:
            logger.exception("embedded scanner stopped unexpectedly; administration API remains up")
        finally:
            stop_event.set()
            with self._guard:
                if self._thread is current:
                    self._thread = None
                    self._lock = None
                    self._stop_event = None
                self._runtime.set_scanner_state(enabled=False, running=False)
            lock.release()

    def disable(self) -> None:
        with self._guard:
            thread = self._thread
            stop_event = self._stop_event
            if stop_event is not None:
                stop_event.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=12.0)
            if thread.is_alive():
                logger.warning("scanner worker did not stop within timeout")
        with self._guard:
            still_running = self._thread is not None and self._thread.is_alive()
            if not still_running:
                self._runtime.set_scanner_state(enabled=False, running=False)
            else:
                self._runtime.set_scanner_state(enabled=True, running=True)

    def shutdown(self) -> None:
        self.disable()
