from __future__ import annotations

import threading
import time

import numpy as np
import pytest

from schimudtaccess.scanner.buffer import FrameBuffer


def test_bounded_buffer_drops_oldest_and_keeps_latest() -> None:
    buffer = FrameBuffer(capacity=1)

    for sequence in range(3):
        buffer.publish(np.full((1, 1), sequence, dtype=np.uint8), sequence)

    assert buffer.published == 3
    assert buffer.dropped == 2
    frame = buffer.get()
    assert frame is not None
    assert frame.sequence == 2
    assert int(frame.image[0, 0]) == 2
    assert buffer.get() is None


def test_buffer_of_two_drops_only_overflow() -> None:
    buffer = FrameBuffer(capacity=2)

    for sequence in range(3):
        buffer.publish(np.zeros((1, 1), dtype=np.uint8), sequence)

    assert buffer.dropped == 1
    first = buffer.get()
    second = buffer.get()
    assert first is not None and first.sequence == 1
    assert second is not None and second.sequence == 2


def test_clear_counts_buffered_frames_as_dropped() -> None:
    buffer = FrameBuffer(capacity=2)
    buffer.publish(np.zeros((1, 1), dtype=np.uint8), 0)
    buffer.publish(np.zeros((1, 1), dtype=np.uint8), 1)

    assert buffer.clear() == 2
    assert buffer.dropped == 2
    assert buffer.get() is None


def test_publish_uses_injected_clock() -> None:
    now = [10.0]
    buffer = FrameBuffer(capacity=1, clock=lambda: now[0])

    now[0] = 12.5
    frame = buffer.publish(np.zeros((1, 1), dtype=np.uint8), 7)

    assert frame.received_at == 12.5
    assert frame.sequence == 7


def test_get_waits_for_arriving_frame() -> None:
    buffer = FrameBuffer(capacity=1)

    def publish_later() -> None:
        time.sleep(0.02)
        buffer.publish(np.zeros((1, 1), dtype=np.uint8), 42)

    thread = threading.Thread(target=publish_later, daemon=True)
    thread.start()
    frame = buffer.get(timeout=1.0)
    thread.join(timeout=1.0)

    assert frame is not None
    assert frame.sequence == 42


def test_invalid_capacity_is_rejected() -> None:
    with pytest.raises(ValueError):
        FrameBuffer(capacity=0)
