"""QR image generation (PNG) and standalone visitor pass helpers."""

from __future__ import annotations

import base64
import contextlib
import struct
import zlib
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO
from pathlib import Path

import numpy as np
import zxingcpp
from PIL import Image, ImageDraw, ImageFont

VISITOR_PASS_INSTRUCTIONS = (
    "Present this QR code to the carport camera.",
    "Hold it steady and flat at a comfortable distance, away from direct glare.",
    "The gate opens after the code is recognised and authorised.",
)
VISITOR_PASS_WARNING = (
    "Anyone who can see, photograph or copy this QR code can present it. Do not share it publicly."
)

PASS_PNG_WIDTH = 1080
PASS_PNG_HEIGHT = 1920

_PASS_LOGO_PATH = Path(__file__).parent / "web" / "static" / "logos" / "schimudtaccess-compact.png"
_GOOGLE_SANS_FONT_PATH = (
    Path(__file__).parent / "web" / "static" / "fonts" / "GoogleSans-Variable.ttf"
)
_REGULAR_FONT_PATHS = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/Library/Fonts/Roboto-Regular.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
)
_BOLD_FONT_PATHS = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/Library/Fonts/Roboto-Bold.ttf",
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
)


@dataclass(frozen=True)
class VisitorPassData:
    name: str
    valid_from: str
    valid_until: str | None
    max_uses: int | None
    payload: str


@dataclass(frozen=True)
class _FontSpec:
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont
    stroke_width: int = 0

    def width(self, text: str) -> float:
        return float(self.font.getlength(text))


@lru_cache(maxsize=64)
def _load_pass_font(size: int, *, bold: bool) -> _FontSpec:
    if _GOOGLE_SANS_FONT_PATH.is_file():
        try:
            font = ImageFont.truetype(str(_GOOGLE_SANS_FONT_PATH), size)
            with contextlib.suppress(OSError, ValueError):
                font.set_variation_by_name("Bold" if bold else "Regular")
            return _FontSpec(font)
        except OSError:
            pass
    paths = _BOLD_FONT_PATHS if bold else _REGULAR_FONT_PATHS
    for candidate in paths:
        if not Path(candidate).is_file():
            continue
        try:
            return _FontSpec(ImageFont.truetype(candidate, size))
        except OSError:
            continue
    if bold:
        for candidate in _REGULAR_FONT_PATHS:
            if not Path(candidate).is_file():
                continue
            try:
                return _FontSpec(
                    ImageFont.truetype(candidate, size),
                    stroke_width=max(1, size // 30),
                )
            except OSError:
                continue
    return _FontSpec(
        ImageFont.load_default(size=size),
        stroke_width=max(1, size // 30) if bold else 0,
    )


def _wrap_text(text: str, font: _FontSpec, max_width: float) -> list[str]:
    lines: list[str] = []
    for raw_line in text.splitlines() or [""]:
        words = raw_line.split()
        if not words:
            lines.append("")
            continue
        current = words[0]
        for word in words[1:]:
            candidate = f"{current} {word}"
            if font.width(candidate) <= max_width:
                current = candidate
                continue
            lines.append(current)
            current = word
            while len(current) > 1 and font.width(current) > max_width:
                cut = len(current)
                while cut > 1 and font.width(current[:cut]) > max_width:
                    cut -= 1
                lines.append(current[:cut])
                current = current[cut:]
        lines.append(current)
    return lines or [""]


def _draw_text(
    draw: ImageDraw.ImageDraw,
    xy: tuple[float, float],
    text: str,
    font: _FontSpec,
    fill: str,
    *,
    anchor: str = "lt",
) -> None:
    draw.text(
        xy,
        text,
        font=font.font,
        fill=fill,
        anchor=anchor,
        stroke_width=font.stroke_width,
        stroke_fill=fill,
    )


def _qr_image(matrix: np.ndarray, *, size: int) -> Image.Image:
    pixels = np.where(matrix < 128, 0, 255).astype(np.uint8)
    small = Image.fromarray(pixels, mode="L")
    return small.resize((size, size), Image.Resampling.NEAREST).convert("RGB")


def render_visitor_pass_png(data: VisitorPassData) -> bytes:
    """Render a phone-screen visitor pass PNG with the largest fitting QR code."""
    width = PASS_PNG_WIDTH
    height = PASS_PNG_HEIGHT
    margin_x = 24
    content_width = width - 2 * margin_x
    top = 44
    bottom = 36

    image = Image.new("RGB", (width, height), "#FFFFFF")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, width, 12), fill="#B20000")

    with Image.open(_PASS_LOGO_PATH) as opened_logo:
        logo = opened_logo.convert("RGBA")
    logo_width = 360
    logo_height = round(logo.height * logo_width / logo.width)
    logo = logo.resize((logo_width, logo_height), Image.Resampling.LANCZOS)

    kind_font = _load_pass_font(30, bold=True)
    name_font = _load_pass_font(56, bold=True)
    name_line_height = 68
    name_lines = _wrap_text(data.name, name_font, content_width)
    name_height = len(name_lines) * name_line_height

    label_font = _load_pass_font(30, bold=False)
    value_font = _load_pass_font(30, bold=True)
    validity_pad = 12
    validity_row_height = 44
    validity_rows: list[tuple[str, str]] = [("Valid from", data.valid_from)]
    if data.valid_until is not None:
        validity_rows.append(("Valid until", data.valid_until))
    if data.max_uses is not None:
        validity_rows.append(("Maximum uses", str(data.max_uses)))
    validity_height = len(validity_rows) * validity_row_height + 2 * validity_pad

    instructions_title_font = _load_pass_font(32, bold=True)
    instructions_title_height = 42
    instructions_font = _load_pass_font(29, bold=False)
    instructions_line_height = 38
    instructions_item_gap = 6
    instruction_prefixes = [f"{index}." for index in range(1, len(VISITOR_PASS_INSTRUCTIONS) + 1)]
    instruction_indent = (
        max(int(instructions_font.width(prefix)) for prefix in instruction_prefixes) + 14
    )
    instruction_lines = [
        _wrap_text(text, instructions_font, content_width - instruction_indent)
        for text in VISITOR_PASS_INSTRUCTIONS
    ]
    instructions_height = (
        instructions_title_height
        + 10
        + sum(len(lines) * instructions_line_height for lines in instruction_lines)
        + instructions_item_gap * max(0, len(instruction_lines) - 1)
    )

    warning_font = _load_pass_font(28, bold=False)
    warning_line_height = 36
    warning_pad_x = 18
    warning_pad_y = 16
    warning_lines = _wrap_text(
        VISITOR_PASS_WARNING, warning_font, content_width - 2 * warning_pad_x
    )
    warning_height = len(warning_lines) * warning_line_height + 2 * warning_pad_y

    gap_header = 26
    gap_name = 22
    gap_qr = 20
    gap_validity = 18
    gap_instructions = 18
    base_gaps = gap_header + gap_name + gap_qr + gap_validity + gap_instructions

    fixed_height = (
        top
        + logo_height
        + name_height
        + validity_height
        + instructions_height
        + warning_height
        + bottom
        + base_gaps
    )
    matrix = qr_matrix(data.payload)
    modules = int(matrix.shape[0])
    max_qr_by_height = max(0, height - fixed_height)
    # The QR image includes its own 4-module quiet zone, so it can use almost
    # the full canvas width while remaining comfortably bordered on white.
    max_qr_side = min(width - 24, max_qr_by_height)
    scale = max_qr_side // modules
    if scale < 1:
        raise ValueError("visitor pass content does not fit on a phone screen")
    qr_side = modules * scale
    slack = max(0, max_qr_by_height - qr_side)
    extra_gap = slack // 5

    y = top
    image.paste(logo, (margin_x, y), logo)
    _draw_text(
        draw,
        (width - margin_x, y + logo_height / 2),
        "VISITOR PASS",
        kind_font,
        "#52565C",
        anchor="rm",
    )
    y += logo_height + gap_header + extra_gap

    for index, line in enumerate(name_lines):
        _draw_text(
            draw,
            (margin_x, y + index * name_line_height),
            line,
            name_font,
            "#25282D",
            anchor="lt",
        )
    y += name_height + gap_name + extra_gap

    qr_image = _qr_image(matrix, size=qr_side)
    image.paste(qr_image, ((width - qr_side) // 2, y))
    y += qr_side + gap_qr + extra_gap

    draw.rectangle((margin_x, y, width - margin_x, y + 1), fill="#E1DDDA")
    row_top = y + validity_pad + 1
    for index, (label, value) in enumerate(validity_rows):
        center_y = row_top + index * validity_row_height + validity_row_height // 2
        _draw_text(draw, (margin_x, center_y), label, label_font, "#52565C", anchor="lm")
        _draw_text(draw, (width - margin_x, center_y), value, value_font, "#25282D", anchor="rm")
    draw.rectangle(
        (margin_x, y + validity_height - 2, width - margin_x, y + validity_height - 1),
        fill="#E1DDDA",
    )
    y += validity_height + gap_validity + extra_gap

    _draw_text(
        draw,
        (margin_x, y),
        "How to use",
        instructions_title_font,
        "#25282D",
        anchor="lt",
    )
    instructions_y = y + instructions_title_height + 10
    for prefix, lines in zip(instruction_prefixes, instruction_lines, strict=True):
        _draw_text(
            draw,
            (margin_x, instructions_y),
            prefix,
            instructions_font,
            "#52565C",
            anchor="lt",
        )
        for index, line in enumerate(lines):
            _draw_text(
                draw,
                (margin_x + instruction_indent, instructions_y + index * instructions_line_height),
                line,
                instructions_font,
                "#25282D",
                anchor="lt",
            )
        instructions_y += len(lines) * instructions_line_height + instructions_item_gap
    y += instructions_height + gap_instructions + extra_gap

    draw.rounded_rectangle(
        (margin_x, y, width - margin_x, y + warning_height),
        radius=14,
        fill="#FFF4DC",
    )
    for index, line in enumerate(warning_lines):
        _draw_text(
            draw,
            (margin_x + warning_pad_x, y + warning_pad_y + index * warning_line_height),
            line,
            warning_font,
            "#7D5300",
            anchor="lt",
        )

    buffer = BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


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


def png_data_uri(png: bytes) -> str:
    encoded = base64.b64encode(png).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def html_data_uri(html: str) -> str:
    encoded = base64.b64encode(html.encode("utf-8")).decode("ascii")
    return f"data:text/html;charset=utf-8;base64,{encoded}"
