"""Scanner CLI and resource-usage reporting (dry-run only in Phase 1)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import resource
import signal
import sys
import threading
import time
from typing import Any

from schimudtaccess.config import Settings
from schimudtaccess.db import DatabaseError
from schimudtaccess.scanner.calibration import settings_with_saved_lens_correction
from schimudtaccess.scanner.ffmpeg import SessionFactory, default_session_factory
from schimudtaccess.scanner.lock import ScannerAlreadyRunningError, ScannerLock
from schimudtaccess.scanner.worker import (
    Detector,
    ScannerWorker,
    WorkerStats,
    dry_run_generic_handler,
    dry_run_handler,
)

logger = logging.getLogger("schimudtaccess.scanner")


def _rusage_snapshot() -> tuple[float, float, float, float]:
    self_usage = resource.getrusage(resource.RUSAGE_SELF)
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (
        self_usage.ru_utime + self_usage.ru_stime,
        child_usage.ru_utime + child_usage.ru_stime,
        float(self_usage.ru_maxrss),
        float(child_usage.ru_maxrss),
    )


def _maxrss_mib(raw: float) -> float:
    # macOS reports bytes; Linux reports kibibytes.
    if sys.platform == "darwin":
        return raw / (1024.0 * 1024.0)
    return raw / 1024.0


def format_stats(stats: WorkerStats) -> str:
    lines = [
        "Scanner summary:",
        f"  elapsed: {stats.elapsed_seconds:.2f} s",
        f"  stream sessions: {stats.stream_sessions} (reconnects: {stats.reconnects})",
        f"  frames received: {stats.frames_received}",
        f"  frames dropped (buffer overflow): {stats.frames_dropped_buffered}",
        f"  frames dropped (stale): {stats.frames_dropped_stale}",
        f"  frames scanned: {stats.frames_scanned}",
        f"  scan errors: {stats.scan_errors}",
        f"  average scan rate: {stats.average_fps:.2f} FPS",
        f"  average detection time: {stats.average_detection_ms:.2f} ms/frame",
        f"  unrelated QR codes detected: {stats.unrelated_qr_ignored}",
        f"  generic QR notifications emitted: {stats.generic_qr_emitted}",
        f"  generic QR duplicates suppressed: {stats.generic_qr_duplicates_suppressed}",
        f"  generic QR handler errors: {stats.generic_qr_handler_errors}",
        f"  duplicates suppressed: {stats.duplicates_suppressed}",
        f"  credential candidates emitted: {stats.candidates_emitted}",
        f"  handler errors: {stats.handler_errors}",
    ]
    return "\n".join(lines)


def stats_to_dict(stats: WorkerStats) -> dict[str, Any]:
    data = dataclasses.asdict(stats)
    data["elapsed_seconds"] = round(stats.elapsed_seconds, 3)
    data["average_fps"] = round(stats.average_fps, 3)
    data["average_detection_ms"] = round(stats.average_detection_ms, 3)
    return data


def run_cli(
    settings: Settings,
    *,
    duration: float | None,
    json_output: bool,
    session_factory: SessionFactory = default_session_factory,
    detector: Detector | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    if not settings.dry_run:
        logger.error("Phase 1 scanner only supports dry-run; set SCHIMUDTACCESS_DRY_RUN=true")
        return 2
    if not settings.rtsp_url_value:
        logger.error("SCHIMUDTACCESS_RTSP_URL is not configured")
        return 2

    stop = stop_event or threading.Event()
    lock = ScannerLock(settings.scanner_lock_file)
    try:
        lock.acquire()
    except ScannerAlreadyRunningError:
        logger.error("another scanner instance is already running")
        return 3

    previous_handlers: dict[signal.Signals, Any] = {}

    def _handle_signal(signum: int, frame: object) -> None:
        logger.info("received signal %d, stopping scanner", signum)
        stop.set()

    try:
        try:
            settings = settings_with_saved_lens_correction(settings)
        except DatabaseError:
            logger.error("could not load saved lens correction")
            return 2
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, _handle_signal)

        worker = ScannerWorker(
            settings,
            dry_run_handler(logger),
            generic_handler=dry_run_generic_handler(logger),
            session_factory=session_factory,
            detector=detector,
        )
        before = _rusage_snapshot()
        wall_start = time.monotonic()
        stats = worker.run(stop_event=stop, max_seconds=duration)
        wall = time.monotonic() - wall_start
        after = _rusage_snapshot()

        cpu_seconds = (after[0] - before[0]) + (after[1] - before[1])
        resources = {
            "wall_seconds": round(wall, 3),
            "cpu_seconds": round(cpu_seconds, 3),
            "cpu_percent_one_core": round((cpu_seconds / wall * 100.0) if wall > 0 else 0.0, 2),
            "python_max_rss_mib": round(_maxrss_mib(after[2]), 2),
            "child_max_rss_mib": round(_maxrss_mib(after[3]), 2),
        }
        if json_output:
            payload = {"stats": stats_to_dict(stats), "resources": resources}
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(format_stats(stats))
            print("Resources:")
            for key, value in resources.items():
                print(f"  {key}: {value}")
        return 0
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
        lock.release()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m schimudtaccess.scanner",
        description="Dry-run QR scanner worker for SchimudtACCESS.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        metavar="SECONDS",
        help="stop after this many seconds and print a summary",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the final statistics and resource usage as JSON",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        settings = Settings()
    except Exception as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.duration is not None and args.duration <= 0:
        print("--duration must be positive", file=sys.stderr)
        return 2
    return run_cli(settings, duration=args.duration, json_output=args.json)
