"""QR recognition and credential payload parsing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import numpy as np
import zxingcpp

from schimudtaccess.credentials.tokens import (
    COMPACT_MIN_TOKEN_LENGTH,
    COMPACT_PAYLOAD_PREFIX,
    MAX_TOKEN_LENGTH,
    MIN_TOKEN_LENGTH,
    PAYLOAD_PREFIX,
    is_valid_legacy_token,
    is_valid_token,
    token_hash,
)

__all__ = [
    "COMPACT_MIN_TOKEN_LENGTH",
    "COMPACT_PAYLOAD_PREFIX",
    "MAX_TOKEN_LENGTH",
    "MIN_TOKEN_LENGTH",
    "PAYLOAD_PREFIX",
    "CredentialCandidate",
    "FrameDetections",
    "GenericQrCandidate",
    "QrDetector",
    "generic_qr_hash",
    "parse_credential_payload",
    "token_hash",
]

_GENERIC_QR_HASH_DOMAIN = b"schimudtaccess:generic-qr:v1:"


@dataclass(frozen=True, slots=True)
class CredentialCandidate:
    """A syntactically plausible credential without the raw token.

    Only the SHA-256 hash is retained so raw bearer tokens cannot leak through
    logs, metrics, or worker callbacks beyond the initial parse.
    """

    token_hash: str

    @property
    def fingerprint(self) -> str:
        """Short non-reversible prefix suitable for logs and metrics."""
        return self.token_hash[:12]


@dataclass(frozen=True, slots=True)
class GenericQrCandidate:
    """An unrelated QR code reduced to a non-reversible, domain-separated hash.

    The decoded payload is never retained, logged, published or executed.
    """

    content_hash: str

    @property
    def fingerprint(self) -> str:
        """Short non-reversible prefix suitable for logs, events and claims."""
        return self.content_hash[:12]


@dataclass(frozen=True, slots=True)
class FrameDetections:
    candidates: tuple[CredentialCandidate, ...]
    unrelated_qr_count: int
    generic_qrs: tuple[GenericQrCandidate, ...] = ()


def generic_qr_hash(text: str) -> str:
    """Hash unrelated QR content without exposing the decoded payload."""
    return hashlib.sha256(_GENERIC_QR_HASH_DOMAIN + text.encode("utf-8")).hexdigest()


def parse_credential_payload(text: str) -> CredentialCandidate | None:
    """Parse v1 legacy or compact v2 QR credentials and return only the hash.

    Anything else is unrelated QR content and is ignored.
    """
    if text.startswith(PAYLOAD_PREFIX):
        token = text[len(PAYLOAD_PREFIX) :]
        if not is_valid_legacy_token(token):
            return None
    elif text.startswith(COMPACT_PAYLOAD_PREFIX):
        token = text[len(COMPACT_PAYLOAD_PREFIX) :]
        if not is_valid_token(token):
            return None
    else:
        return None
    return CredentialCandidate(token_hash=token_hash(token))


class QrDetector:
    """Detect QR codes in grayscale frames using ZXing-C++."""

    def __init__(self) -> None:
        self._formats = zxingcpp.BarcodeFormats(zxingcpp.BarcodeFormat.QRCode)

    def detect(self, image: np.ndarray) -> FrameDetections:
        if image.ndim != 2 or image.dtype != np.uint8:
            raise ValueError("detector expects a 2D uint8 grayscale frame")
        found = zxingcpp.read_barcodes(
            image,
            formats=self._formats,
            try_rotate=True,
            try_downscale=True,
            try_invert=True,
        )
        candidates: dict[str, CredentialCandidate] = {}
        generic: dict[str, GenericQrCandidate] = {}
        unrelated = 0
        for barcode in found:
            if barcode.format != zxingcpp.BarcodeFormat.QRCode:
                unrelated += 1
                continue
            candidate = parse_credential_payload(barcode.text)
            if candidate is None:
                unrelated += 1
                content_hash = generic_qr_hash(barcode.text)
                generic.setdefault(content_hash, GenericQrCandidate(content_hash))
                continue
            candidates.setdefault(candidate.token_hash, candidate)
        return FrameDetections(
            candidates=tuple(candidates.values()),
            unrelated_qr_count=unrelated,
            generic_qrs=tuple(generic.values()),
        )
