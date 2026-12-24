"""FFmpeg RTSP ingestion for the QR scanner.

FFmpeg is used as a short-lived subprocess that reads from the configured
go2rtc RTSP stream and writes fixed-size raw grayscale frames to stdout. The
subprocess is terminated and reaped before another one is started.
"""

from __future__ import annotations

import logging
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import IO

import numpy as np

from schimudtaccess.config import Settings
from schimudtaccess.scanner.buffer import FrameBuffer

logger = logging.getLogger(__name__)

_RTSP_URL_RE = re.compile(r"rtsps?://[^\s'\"<>]+", re.IGNORECASE)


def redact_rtsp_urls(text: str) -> str:
    """Remove any RTSP URLs (and therefore possible credentials) from text."""
    return _RTSP_URL_RE.sub("rtsp://<redacted>", text)


def _format_number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else f"{value:g}"


def build_ffmpeg_command(settings: Settings) -> list[str]:
    """Build the FFmpeg command that ingests the go2rtc RTSP stream as gray frames."""
    url = settings.rtsp_url_value
    if not url:
        raise ValueError("SCHIMUDTACCESS_RTSP_URL is required to start the scanner")

    filters: list[str] = [f"fps={_format_number(settings.scan_fps)}"]
    if settings.scan_lens_correction:
        filters.append(
            f"lenscorrection=k1={settings.scan_lens_k1}:k2={settings.scan_lens_k2}"
            f":cx={settings.scan_lens_cx}:cy={settings.scan_lens_cy}:i=bilinear"
        )
    region = settings.scan_region_value
    if region is not None:
        filters.append(f"crop={region.width}:{region.height}:{region.x}:{region.y}")
    filters.append(
        f"scale={settings.scan_width}:{settings.scan_height}:force_original_aspect_ratio=decrease"
    )
    filters.append(
        f"pad={settings.scan_width}:{settings.scan_height}:(ow-iw)/2:(oh-ih)/2:color=black"
    )
    filters.append("format=gray")

    command = [
        settings.ffmpeg_path,
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
    ]
    if settings.ffmpeg_hwaccel:
        command.extend(["-hwaccel", settings.ffmpeg_hwaccel])
    command.extend(
        [
            "-rtsp_transport",
            "tcp",
            "-i",
            url,
            "-an",
            "-sn",
            "-dn",
            "-vf",
            ",".join(filters),
            "-f",
            "rawvideo",
            "-pix_fmt",
            "gray",
            "-",
        ]
    )
    return command


class StreamSession:
    """Interface for one connection attempt to the video stream."""

    def start(self) -> None:
        raise NotImplementedError

    def has_ended(self) -> bool:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def exit_summary(self) -> str:
        return ""


class FFmpegStreamSession(StreamSession):
    """One FFmpeg subprocess feeding raw grayscale frames into a :class:`FrameBuffer`.

    A session owns at most one subprocess. ``close`` terminates and reaps it
    before returning, so callers can never accidentally overlap two FFmpeg
    processes across reconnects.
    """

    def __init__(self, settings: Settings, buffer: FrameBuffer) -> None:
        self._settings = settings
        self._buffer = buffer
        self._width = settings.scan_width
        self._height = settings.scan_height
        self._frame_size = self._width * self._height
        self._process: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._stderr_tail: deque[str] = deque(maxlen=10)
        self._stderr_lock = threading.Lock()
        self._sequence = 0
        self._last_exit_code: int | None = None

    def start(self) -> None:
        if self._process is not None:
            raise RuntimeError("stream session already started")
        command = build_ffmpeg_command(self._settings)
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        self._reader_thread = threading.Thread(
            target=self._read_frames, name="ffmpeg-frame-reader", daemon=True
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, name="ffmpeg-stderr-reader", daemon=True
        )
        self._reader_thread.start()
        self._stderr_thread.start()

    def has_ended(self) -> bool:
        process = self._process
        if process is None:
            return True
        if process.poll() is None:
            return False
        reader = self._reader_thread
        return reader is None or not reader.is_alive()

    def close(self) -> None:
        self._stop.set()
        process = self._process
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        logger.warning("ffmpeg did not exit after kill")
            self._last_exit_code = process.poll()
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        logger.debug("error closing ffmpeg pipe", exc_info=True)
        for thread in (self._reader_thread, self._stderr_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=3.0)
        self._reader_thread = None
        self._stderr_thread = None
        self._process = None

    def exit_summary(self) -> str:
        process = self._process
        code = process.poll() if process is not None else self._last_exit_code
        with self._stderr_lock:
            tail = self._stderr_tail[-1] if self._stderr_tail else ""
        if tail:
            return f"exit_code={code} stderr={tail}"
        return f"exit_code={code}"

    def _read_frames(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        stream = process.stdout
        try:
            while True:
                raw = self._read_exact(stream, self._frame_size)
                if raw is None:
                    break
                if self._stop.is_set():
                    # Keep draining the pipe while shutting down so FFmpeg is
                    # not blocked on a full stdout pipe and can handle SIGTERM.
                    continue
                image = np.frombuffer(raw, dtype=np.uint8).reshape(self._height, self._width)
                self._sequence += 1
                self._buffer.publish(image, self._sequence)
        except (OSError, ValueError):
            if not self._stop.is_set():
                logger.debug("frame reader stopped after pipe error", exc_info=True)

    def _read_exact(self, stream: IO[bytes], size: int) -> bytes | None:
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = stream.read(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _drain_stderr(self) -> None:
        process = self._process
        if process is None or process.stderr is None:
            return
        stream = process.stderr
        try:
            for raw_line in iter(stream.readline, b""):
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                line = redact_rtsp_urls(line)
                url = self._settings.rtsp_url_value
                if url:
                    line = line.replace(url, "rtsp://<redacted>")
                with self._stderr_lock:
                    self._stderr_tail.append(line[:300])
        except (OSError, ValueError):
            pass


SessionFactory = Callable[[Settings, FrameBuffer], StreamSession]


def default_session_factory(settings: Settings, buffer: FrameBuffer) -> StreamSession:
    return FFmpegStreamSession(settings, buffer)


def wait_for(predicate: Callable[[], bool], timeout: float) -> bool:
    """Small polling helper used by tests and callers waiting for process state."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()
