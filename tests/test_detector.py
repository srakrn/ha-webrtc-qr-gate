from __future__ import annotations

import hashlib
from dataclasses import fields

import numpy as np
import pytest
import zxingcpp

from schimudtaccess.scanner.detector import (
    CredentialCandidate,
    GenericQrCandidate,
    QrDetector,
    generic_qr_hash,
    parse_credential_payload,
    token_hash,
)


def make_qr_frame(
    payload: str,
    *,
    width: int = 640,
    height: int = 480,
    scale: int = 8,
) -> np.ndarray:
    barcode = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    module_image = np.array(barcode.to_image(), dtype=np.uint8)
    enlarged = np.kron(module_image, np.ones((scale, scale), dtype=np.uint8))
    canvas = np.full((height, width), 255, dtype=np.uint8)
    qr_height, qr_width = enlarged.shape
    assert qr_height <= height and qr_width <= width
    top = (height - qr_height) // 2
    left = (width - qr_width) // 2
    canvas[top : top + qr_height, left : left + qr_width] = enlarged
    return canvas


VALID_TOKEN = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"


def test_parse_credential_payload_returns_hash_only() -> None:
    candidate = parse_credential_payload(f"schimudtaccess:v1:{VALID_TOKEN}")

    assert candidate is not None
    assert candidate.token_hash == hashlib.sha256(VALID_TOKEN.encode()).hexdigest()
    assert candidate.token_hash == token_hash(VALID_TOKEN)
    assert len(candidate.fingerprint) == 12
    assert VALID_TOKEN not in repr(candidate)
    assert [field.name for field in fields(candidate)] == ["token_hash"]


@pytest.mark.parametrize(
    "payload",
    [
        "https://example.com/",
        "schimudtaccess:v1:",
        "schimudtaccess:v2:" + VALID_TOKEN,
        "schimudtaccess:v1:short",
        "schimudtaccess:v1:" + "a" * 129,
        "schimudtaccess:v1:" + "a" * 31 + "!",
        "SCHIMUDTACCESS:V1:" + VALID_TOKEN,
        "sa:v2:",
        "sa:v2:short",
        "sa:v2:" + "a" * 129,
        "sa:v3:" + "a" * 24,
        "SA:V2:" + "a" * 24,
    ],
)
def test_unrelated_payloads_are_ignored(payload: str) -> None:
    assert parse_credential_payload(payload) is None


def test_compact_v2_payload_is_accepted_with_shorter_token() -> None:
    token = "aB3_-" * 5  # 25 characters, over 128 bits of entropy
    candidate = parse_credential_payload(f"sa:v2:{token}")
    assert candidate is not None
    assert candidate.token_hash == token_hash(token)
    assert parse_credential_payload("sa:v2:" + "a" * 21) is None
    assert parse_credential_payload("sa:v2:" + "a" * 22) is not None


def test_token_charset_allows_urlsafe_symbols_and_minimum_length() -> None:
    token = "aB3_-" * 7  # 35 characters, more than 128 bits
    candidate = parse_credential_payload(f"schimudtaccess:v1:{token}")

    assert candidate is not None
    assert candidate.token_hash == token_hash(token)


def test_short_token_is_rejected() -> None:
    assert parse_credential_payload("schimudtaccess:v1:" + "a" * 31) is None


def test_detector_finds_valid_qr_candidate() -> None:
    frame = make_qr_frame(f"schimudtaccess:v1:{VALID_TOKEN}")

    result = QrDetector().detect(frame)

    assert len(result.candidates) == 1
    assert result.candidates[0] == CredentialCandidate(token_hash=token_hash(VALID_TOKEN))
    assert result.unrelated_qr_count == 0


def test_detector_finds_compact_v2_qr_candidate() -> None:
    token = "aB3_-" * 5
    frame = make_qr_frame(f"sa:v2:{token}")

    result = QrDetector().detect(frame)

    assert len(result.candidates) == 1
    assert result.candidates[0] == CredentialCandidate(token_hash=token_hash(token))


def test_detector_ignores_unrelated_qr_codes_but_fingerprints_them() -> None:
    payload = "https://example.com/not-a-credential"
    frame = make_qr_frame(payload)

    result = QrDetector().detect(frame)

    assert result.candidates == ()
    assert result.unrelated_qr_count == 1
    assert len(result.generic_qrs) == 1
    generic = result.generic_qrs[0]
    assert generic == GenericQrCandidate(content_hash=generic_qr_hash(payload))
    assert generic.content_hash != token_hash(payload)
    assert payload not in repr(generic)
    assert len(generic.fingerprint) == 12


def test_detector_returns_nothing_for_blank_frame() -> None:
    result = QrDetector().detect(np.full((480, 640), 255, dtype=np.uint8))

    assert result.candidates == ()
    assert result.generic_qrs == ()
    assert result.unrelated_qr_count == 0


def test_detector_rejects_invalid_image_shape_or_type() -> None:
    with pytest.raises(ValueError):
        QrDetector().detect(np.zeros((10, 10, 3), dtype=np.uint8))
    with pytest.raises(ValueError):
        QrDetector().detect(np.zeros((10, 10), dtype=np.float32))
