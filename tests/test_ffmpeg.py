from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from schimudtaccess.config import Settings
from schimudtaccess.scanner.buffer import FrameBuffer
from schimudtaccess.scanner.ffmpeg import (
    FFmpegStreamSession,
    build_ffmpeg_command,
    redact_rtsp_urls,
    wait_for,
)


def make_settings(**values: object) -> Settings:
    defaults: dict[str, object] = {
        "rtsp_url": "rtsp://user:secret@10.1.2.96:8554/tapo_d235_sd",
        "scan_fps": 3,
        "scan_width": 640,
        "scan_height": 480,
        "dry_run": True,
    }
    defaults.update(values)
    return Settings(_env_file=None, **defaults)


def write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}")
    path.chmod(0o755)
    return path


def test_build_ffmpeg_command_uses_go2rtc_rtsp_and_raw_gray_frames() -> None:
    settings = make_settings(
        scan_fps=3,
        scan_width=640,
        scan_height=480,
        scan_region="100,50,300,200",
        ffmpeg_hwaccel="vaapi",
        ffmpeg_path="/usr/bin/ffmpeg",
    )

    command = build_ffmpeg_command(settings)

    assert command[0] == "/usr/bin/ffmpeg"
    assert "-nostdin" in command
    assert "-rtsp_transport" in command
    assert command[command.index("-rtsp_transport") + 1] == "tcp"
    assert "-hwaccel" in command
    assert command.index("-hwaccel") < command.index("-i")
    assert command[command.index("-i") + 1] == settings.rtsp_url_value
    assert "-an" in command
    assert command[command.index("-f") + 1] == "rawvideo"
    assert command[command.index("-pix_fmt") + 1] == "gray"
    assert command[-1] == "-"
    filter_arg = command[command.index("-vf") + 1]
    assert filter_arg.startswith("fps=3,crop=300:200:100:50,")
    assert "scale=640:480:force_original_aspect_ratio=decrease" in filter_arg
    assert "pad=640:480" in filter_arg
    assert filter_arg.endswith("format=gray")


def test_build_ffmpeg_command_without_optional_settings() -> None:
    settings = make_settings(scan_fps=2.5)

    command = build_ffmpeg_command(settings)

    assert "-hwaccel" not in command
    filter_arg = command[command.index("-vf") + 1]
    assert filter_arg.startswith("fps=2.5,scale=")
    assert "crop=" not in filter_arg
    assert "lenscorrection=" not in filter_arg


def test_lens_correction_runs_after_sampling_before_crop_and_scale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_SCAN_LENS_CORRECTION", "true")
    monkeypatch.setenv("SCHIMUDTACCESS_SCAN_LENS_K1", "-0.25")
    monkeypatch.setenv("SCHIMUDTACCESS_SCAN_LENS_K2", "-0.1")
    monkeypatch.setenv("SCHIMUDTACCESS_SCAN_LENS_CX", "0.47")
    monkeypatch.setenv("SCHIMUDTACCESS_SCAN_LENS_CY", "0.53")
    command = build_ffmpeg_command(make_settings(scan_region="100,50,300,200"))

    filters = command[command.index("-vf") + 1].split(",")
    assert filters[:4] == [
        "fps=3",
        "lenscorrection=k1=-0.25:k2=-0.1:cx=0.47:cy=0.53:i=bilinear",
        "crop=300:200:100:50",
        "scale=640:480:force_original_aspect_ratio=decrease",
    ]


def test_build_ffmpeg_command_requires_rtsp_url() -> None:
    with pytest.raises(ValueError):
        build_ffmpeg_command(Settings(_env_file=None, rtsp_url=None))


def test_redact_rtsp_urls_removes_credentials() -> None:
    text = (
        "failed rtsp://user:secret@10.1.2.96:8554/tapo_d235_sd and "
        "RTSPS://another:token@example.net/live"
    )

    redacted = redact_rtsp_urls(text)

    assert "secret" not in redacted
    assert "token" not in redacted
    assert "user" not in redacted
    assert redacted.count("rtsp://<redacted>") == 2


def test_ffmpeg_session_reads_fixed_size_gray_frames(tmp_path: Path) -> None:
    width, height = 4, 3
    script = write_script(
        tmp_path / "fake-ffmpeg",
        (
            "import sys\n"
            f"sys.stdout.buffer.write(bytes([123]) * {width * height})\n"
            "sys.stdout.buffer.flush()\n"
        ),
    )
    settings = make_settings(
        ffmpeg_path=str(script),
        scan_width=width,
        scan_height=height,
    )
    buffer = FrameBuffer()
    session = FFmpegStreamSession(settings, buffer)

    session.start()
    assert wait_for(session.has_ended, timeout=5.0)
    session.close()

    frame = buffer.get()
    assert frame is not None
    assert frame.sequence == 1
    assert frame.image.shape == (height, width)
    assert frame.image.dtype.name == "uint8"
    assert int(frame.image[0, 0]) == 123
    assert buffer.published == 1


def test_ffmpeg_session_cannot_be_started_twice(tmp_path: Path) -> None:
    script = write_script(tmp_path / "fake-ffmpeg", "import time\ntime.sleep(30)\n")
    session = FFmpegStreamSession(make_settings(ffmpeg_path=str(script)), FrameBuffer())
    session.start()
    try:
        with pytest.raises(RuntimeError):
            session.start()
    finally:
        session.close()


def test_ffmpeg_session_close_terminates_and_reaps_process(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    script = write_script(
        tmp_path / "fake-ffmpeg",
        (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(30)\n"
        ),
    )
    session = FFmpegStreamSession(make_settings(ffmpeg_path=str(script)), FrameBuffer())
    session.start()
    assert wait_for(pid_file.exists, timeout=5.0)
    pid = int(pid_file.read_text())

    started = time.monotonic()
    session.close()
    elapsed = time.monotonic() - started

    assert elapsed < 5.0
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_ffmpeg_session_close_is_prompt_while_frames_are_streaming(tmp_path: Path) -> None:
    script = write_script(
        tmp_path / "fake-ffmpeg",
        (
            "import os, pathlib, sys, time\n"
            f"pathlib.Path({str(tmp_path / 'pid')!r}).write_text(str(os.getpid()))\n"
            "chunk = bytes([42]) * (4 * 3)\n"
            "while True:\n"
            "    sys.stdout.buffer.write(chunk)\n"
            "    sys.stdout.buffer.flush()\n"
            "    time.sleep(0.05)\n"
        ),
    )
    session = FFmpegStreamSession(
        make_settings(ffmpeg_path=str(script), scan_width=4, scan_height=3), FrameBuffer()
    )
    session.start()
    assert wait_for((tmp_path / "pid").exists, timeout=5.0)

    started = time.monotonic()
    session.close()
    elapsed = time.monotonic() - started

    assert elapsed < 2.0


def test_ffmpeg_session_stderr_summary_redacts_url(tmp_path: Path) -> None:
    script = write_script(
        tmp_path / "fake-ffmpeg",
        (
            "import sys\n"
            "sys.stderr.write('rtsp://user:secret@10.1.2.96:8554/tapo_d235_sd failed\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n"
        ),
    )
    settings = make_settings(ffmpeg_path=str(script))
    session = FFmpegStreamSession(settings, FrameBuffer())
    session.start()
    assert wait_for(session.has_ended, timeout=5.0)
    session.close()

    summary = session.exit_summary()
    assert "secret" not in summary
    assert "user" not in summary
    assert "rtsp://<redacted>" in summary
    assert "exit_code=1" in summary
