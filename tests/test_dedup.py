from __future__ import annotations

import pytest

from schimudtaccess.scanner.dedup import DuplicateSuppressor


def test_same_code_is_emitted_once_while_continuously_visible() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    assert suppressor.filter(0.0, ["a", "a"]) == ("a",)
    assert suppressor.filter(0.33, ["a"]) == ()
    assert suppressor.filter(0.66, ["a"]) == ()
    assert len(suppressor) == 1


def test_brief_detection_gap_does_not_rearm() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    assert suppressor.filter(0.0, ["a"]) == ("a",)
    assert suppressor.filter(1.0, []) == ()
    assert suppressor.filter(4.0, ["a"]) == ()
    assert suppressor.filter(5.5, ["a"]) == ()


def test_code_rearms_after_long_enough_absence() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    assert suppressor.filter(0.0, ["a"]) == ("a",)
    assert suppressor.filter(1.0, []) == ()
    assert suppressor.filter(6.0, []) == ()
    assert suppressor.filter(6.5, ["a"]) == ("a",)


def test_observation_interruption_resets_absence_evidence() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    assert suppressor.filter(0.0, ["a"]) == ("a",)
    assert suppressor.filter(1.0, []) == ()
    suppressor.interrupt_observations()
    assert suppressor.filter(10.0, []) == ()
    assert suppressor.filter(10.5, ["a"]) == ()


def test_different_codes_are_tracked_independently() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    assert suppressor.filter(0.0, ["a", "b"]) == ("a", "b")
    assert suppressor.filter(0.3, ["a", "b"]) == ()
    assert suppressor.filter(0.6, ["a", "c"]) == ("c",)


def test_stale_state_is_pruned() -> None:
    suppressor = DuplicateSuppressor(absence_seconds=5.0)

    suppressor.filter(0.0, ["a", "b"])
    suppressor.filter(1.0, [])
    suppressor.filter(10.0, [])

    assert len(suppressor) == 0


def test_non_positive_window_is_rejected() -> None:
    with pytest.raises(ValueError):
        DuplicateSuppressor(0)
