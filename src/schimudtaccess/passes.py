"""QR image generation (PNG) and standalone visitor pass helpers."""

from __future__ import annotations

import base64
import struct
import zlib

import numpy as np
import zxingcpp


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    checksum = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", checksum)


def encode_grayscale_png(pixels: np.ndarray) -> bytes:
    """Encode a 2D uint8 grayscale array as a PNG using only the standard library."""
    if pixels.ndim != 2:
        raise ValueError("PNG encoder expects a 2D grayscale array")
    height, width = pixels.shape
    rows = b"".join(
        b"\x00" + pixels[row].astype(np.uint8, copy=False).tobytes() for row in range(height)
    )
    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    body = zlib.compress(rows, level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"IDAT", body)
        + _png_chunk(b"IEND", b"")
    )


def qr_matrix(payload: str) -> np.ndarray:
    barcode = zxingcpp.create_barcode(
        payload,
        zxingcpp.BarcodeFormat.QRCode,
        ec_level="L",
    )
    if not barcode.valid:
        raise ValueError("could not generate QR code")
    matrix = np.array(barcode.to_image(), dtype=np.uint8)
    if matrix.ndim != 2:
        raise ValueError("unexpected QR image shape")
    return matrix


def qr_png_bytes(payload: str, *, scale: int = 4, border_modules: int = 0) -> bytes:
    if scale < 1:
        raise ValueError("scale must be positive")
    matrix = qr_matrix(payload)
    if border_modules > 0:
        matrix = np.pad(
            matrix,
            pad_width=border_modules,
            mode="constant",
            constant_values=255,
        )
    enlarged = np.kron(matrix, np.ones((scale, scale), dtype=np.uint8))
    return encode_grayscale_png(enlarged)


def qr_data_uri(payload: str, *, scale: int = 4, border_modules: int = 0) -> str:
    png = qr_png_bytes(payload, scale=scale, border_modules=border_modules)
    encoded = base64.b64encode(png).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def qr_svg_text(payload: str, *, module_scale: int = 4) -> str:
    """Render a compact scalable SVG QR code (quiet zone included by ZXing)."""
    if module_scale < 1:
        raise ValueError("module_scale must be positive")
    matrix = qr_matrix(payload)
    height, width = matrix.shape
    dark = matrix < 128
    commands: list[str] = []
    for y in range(height):
        x = 0
        while x < width:
            if not dark[y, x]:
                x += 1
                continue
            start = x
            while x < width and dark[y, x]:
                x += 1
            length = x - start
            commands.append(f"M{start} {y}h{length}v1h-{length}Z")
    pixel_width = width * module_scale
    pixel_height = height * module_scale
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{pixel_width}" '
        f'height="{pixel_height}" viewBox="0 0 {width} {height}" '
        'shape-rendering="crispEdges" role="img" aria-label="QR code">'
        '<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{"".join(commands)}" fill="#000000"/>'
        "</svg>"
    )


def qr_svg_data_uri(payload: str, *, module_scale: int = 4) -> str:
    svg = qr_svg_text(payload, module_scale=module_scale).encode("utf-8")
    encoded = base64.b64encode(svg).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def html_data_uri(html: str) -> str:
    encoded = base64.b64encode(html.encode("utf-8")).decode("ascii")
    return f"data:text/html;charset=utf-8;base64,{encoded}"
