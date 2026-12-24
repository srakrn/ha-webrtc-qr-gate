"""Owns the embedded scanner worker thread and its single-instance lock."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from schimudtaccess.access import AccessController
from schimudtaccess.config import Settings
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.calibration import settings_with_saved_lens_correction
from schimudtaccess.scanner.detector import CredentialCandidate, GenericQrCandidate
from schimudtaccess.scanner.lock import ScannerAlreadyRunningError, ScannerLock
from schimudtaccess.scanner.worker import ScannerWorker

logger = logging.getLogger(__name__)

WorkerFactory = Callable[[Settings, AccessController, RuntimeState, threading.Event], ScannerWorker]


def default_worker_factory(
    settings: Settings,
    access_controller: AccessController,
    runtime: RuntimeState,
    stop_event: threading.Event,
) -> ScannerWorker:
    def handle(candidate: CredentialCandidate) -> None:
        access_controller.handle_candidate(candidate, stop_event=stop_event)

    def handle_generic(generic: GenericQrCandidate) -> None:
        access_controller.handle_generic_qr(generic, stop_event=stop_event)

    return ScannerWorker(
        settings,
        handle,
        generic_handler=handle_generic,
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
        self._shutting_down = False

    @property
    def running(self) -> bool:
        with self._guard:
            return self._thread is not None and self._thread.is_alive()

    def enable(self) -> bool:
        with self._guard:
            if self._shutting_down:
                return False
            if self._thread is not None and self._thread.is_alive():
                return self._stop_event is not None and not self._stop_event.is_set()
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
            except OSError:
                logger.exception("cannot enable scanner: could not acquire scanner lock")
                self._runtime.set_scanner_state(enabled=False, running=False)
                return False
            stop_event = threading.Event()
            try:
                worker = self._worker_factory(
                    settings_with_saved_lens_correction(self._settings),
                    self._access_controller,
                    self._runtime,
                    stop_event,
                )
            except Exception:
                lock.release()
                logger.exception("cannot enable scanner: worker could not be created")
                self._runtime.set_scanner_state(enabled=False, running=False)
                return False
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
                lock.release()
                if self._thread is current:
                    self._thread = None
                    self._lock = None
                    self._stop_event = None
                self._runtime.set_scanner_state(enabled=False, running=False)

    def disable(self, *, timeout: float = 12.0) -> bool:
        with self._guard:
            thread = self._thread
            stop_event = self._stop_event
            if stop_event is not None:
                stop_event.set()
                self._runtime.set_scanner_state(enabled=False, running=True)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
            if thread.is_alive():
                logger.warning("scanner worker did not stop within timeout")
        with self._guard:
            return self._thread is None

    def shutdown(self) -> None:
        with self._guard:
            self._shutting_down = True
        self.disable()
