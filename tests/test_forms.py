from __future__ import annotations

import struct
from datetime import UTC, datetime, time
from io import BytesIO

import numpy as np
import pytest
import zxingcpp
from PIL import Image

from schimudtaccess.credentials import RecurringWindow, build_payload, generate_token
from schimudtaccess.passes import (
    PASS_PNG_HEIGHT,
    PASS_PNG_WIDTH,
    VisitorPassData,
    encode_grayscale_png,
    qr_data_uri,
    qr_matrix,
    qr_png_bytes,
    qr_svg_data_uri,
    qr_svg_text,
    render_visitor_pass_png,
)
from schimudtaccess.web.forms import (
    parse_local_datetime,
    parse_recurring_windows,
)


def test_parse_local_datetime_uses_configured_timezone() -> None:
    parsed = parse_local_datetime("2026-12-23T16:00", "Asia/Bangkok")
    assert parsed == datetime(2026, 12, 23, 9, 0, tzinfo=UTC)
    assert parse_local_datetime("  ", "Asia/Bangkok") is None
    assert parse_local_datetime("2026-12-23T09:00+00:00", "Asia/Bangkok") == datetime(
        2026, 12, 23, 9, 0, tzinfo=UTC
    )
    with pytest.raises(ValueError):
        parse_local_datetime("not-a-date", "Asia/Bangkok")


def test_parse_recurring_windows() -> None:
    windows = parse_recurring_windows(
        "# comment\nMon-Fri 09:00-17:00\nSat,Sun 10:00-14:30\n4 22:00-06:00\nFri-Mon 00:00-01:00\n"
    )
    assert windows == (
        RecurringWindow(days=frozenset({0, 1, 2, 3, 4}), start=time(9), end=time(17)),
        RecurringWindow(days=frozenset({5, 6}), start=time(10), end=time(14, 30)),
        RecurringWindow(days=frozenset({4}), start=time(22), end=time(6)),
        RecurringWindow(days=frozenset({4, 5, 6, 0}), start=time(0), end=time(1)),
    )
    assert parse_recurring_windows("\n# only comment\n") == ()


@pytest.mark.parametrize(
    "text",
    [
        "Mon",
        "Xyz 09:00-17:00",
        "Mon 25:00-17:00",
        "Mon 09:00-17:60",
        "Mon 09:00-09:00",
        "Mon 9-17",
    ],
)
def test_parse_recurring_windows_rejects_invalid_lines(text: str) -> None:
    with pytest.raises(ValueError):
        parse_recurring_windows(text)


def test_qr_png_is_valid_and_decodable() -> None:
    payload = build_payload(generate_token())
    assert len(payload) == 30
    matrix = qr_matrix(payload)
    assert matrix.shape == (33, 33)  # 25 QR modules + 4-module quiet zone
    png = qr_png_bytes(payload, scale=4)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"IHDR" in png and b"IDAT" in png and b"IEND" in png
    uri = qr_data_uri(payload, scale=2)
    assert uri.startswith("data:image/png;base64,")

    compact = qr_png_bytes(payload)
    assert compact.startswith(b"\x89PNG\r\n\x1a\n")
    assert compact[16:24] == struct.pack(">II", matrix.shape[1] * 4, matrix.shape[0] * 4)
    padded = np.pad(matrix, 4, mode="constant", constant_values=255)
    enlarged = np.kron(padded, np.ones((4, 4), dtype=np.uint8))
    results = zxingcpp.read_barcodes(enlarged)
    assert [item.text for item in results] == [payload]

    svg = qr_svg_text(payload)
    assert svg.startswith("<svg ")
    assert 'viewBox="0 0 ' in svg
    assert "<path d=" in svg
    assert payload not in svg
    assert qr_svg_data_uri(payload).startswith("data:image/svg+xml;base64,")

    with pytest.raises(ValueError):
        encode_grayscale_png(np.zeros((2, 2, 2), dtype=np.uint8))
    with pytest.raises(ValueError):
        qr_png_bytes(payload, scale=0)
    with pytest.raises(ValueError):
        qr_svg_text(payload, module_scale=0)


def test_visitor_pass_png_uses_google_sans_font() -> None:
    from schimudtaccess.passes import _load_pass_font

    assert _load_pass_font(30, bold=False).font.getname() == ("Google Sans", "Regular")
    assert _load_pass_font(30, bold=True).font.getname() == ("Google Sans", "Bold")


def test_visitor_pass_png_fits_phone_canvas_and_qr_decodes() -> None:
    payload = build_payload(generate_token())
    data = VisitorPassData(
        name="Alex — visitor",
        valid_from="24 Dec 2026, 16:00",
        valid_until="01 Jan 2027, 12:00",
        max_uses=3,
        payload=payload,
    )
    png = render_visitor_pass_png(data)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert png[16:24] == struct.pack(">II", PASS_PNG_WIDTH, PASS_PNG_HEIGHT)
    image = Image.open(BytesIO(png))
    assert image.size == (PASS_PNG_WIDTH, PASS_PNG_HEIGHT)
    results = zxingcpp.read_barcodes(np.array(image.convert("L")))
    assert [item.text for item in results] == [payload]


def test_visitor_pass_png_rejects_content_that_cannot_fit() -> None:
    payload = build_payload(generate_token())
    data = VisitorPassData(
        name="x " * 800,
        valid_from="24 Dec 2026, 16:00",
        valid_until=None,
        max_uses=None,
        payload=payload,
    )
    with pytest.raises(ValueError, match="does not fit"):
        render_visitor_pass_png(data)
