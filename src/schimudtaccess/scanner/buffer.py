"""Bounded single-consumer frame buffer.

Only the newest frames are kept. If the consumer falls behind, older frames
are dropped instead of allowing memory use or latency to grow without bound.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True, slots=True)
class Frame:
    """One decoded grayscale frame held in memory only (never persisted)."""

    image: np.ndarray
    sequence: int
    received_at: float


class FrameBuffer:
    """Thread-safe bounded buffer that discards old frames when full."""

    def __init__(self, capacity: int = 1, clock: Callable[[], float] = time.monotonic) -> None:
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self._capacity = capacity
        self._clock = clock
        self._frames: deque[Frame] = deque()
        self._condition = threading.Condition()
        self._published = 0
        self._dropped = 0

    def publish(self, image: np.ndarray, sequence: int) -> Frame:
        """Store a frame, replacing older frames if the buffer is full."""
        frame = Frame(image=image, sequence=sequence, received_at=self._clock())
        with self._condition:
            if len(self._frames) >= self._capacity:
                self._frames.popleft()
                self._dropped += 1
            self._frames.append(frame)
            self._published += 1
            self._condition.notify()
        return frame

    def get(self, timeout: float = 0.0) -> Frame | None:
        """Remove the oldest buffered frame, waiting up to ``timeout`` seconds."""
        with self._condition:
            if not self._frames:
                if timeout > 0:
                    self._condition.wait(timeout)
                if not self._frames:
                    return None
            return self._frames.popleft()

    def clear(self) -> int:
        """Discard buffered frames and return how many were removed."""
        with self._condition:
            removed = len(self._frames)
            self._frames.clear()
            self._dropped += removed
            return removed

    @property
    def published(self) -> int:
        with self._condition:
            return self._published

    @property
    def dropped(self) -> int:
        with self._condition:
            return self._dropped

    def __len__(self) -> int:
        with self._condition:
            return len(self._frames)
