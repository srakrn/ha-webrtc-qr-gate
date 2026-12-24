from __future__ import annotations

from pathlib import Path

import pytest

from schimudtaccess.scanner.lock import ScannerAlreadyRunningError, ScannerLock


def test_lock_prevents_second_holder_and_allows_after_release(tmp_path: Path) -> None:
    path = tmp_path / "data" / "scanner.lock"
    first = ScannerLock(path)
    second = ScannerLock(path)

    first.acquire()
    try:
        assert path.exists()
        with pytest.raises(ScannerAlreadyRunningError):
            second.acquire()
    finally:
        first.release()

    second.acquire()
    second.release()


def test_lock_is_idempotently_released(tmp_path: Path) -> None:
    lock = ScannerLock(tmp_path / "scanner.lock")
    with lock:
        pass
    lock.release()
    with lock:
        pass


def test_same_instance_cannot_acquire_twice(tmp_path: Path) -> None:
    lock = ScannerLock(tmp_path / "scanner.lock")
    lock.acquire()
    try:
        with pytest.raises(RuntimeError):
            lock.acquire()
    finally:
        lock.release()
