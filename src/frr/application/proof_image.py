"""Draw a proof-of-concept excerpt as an image, for documents that cannot
render styled HTML (Word).

The picture matches the HTML report's figure: line numbers in a gutter, the
enclosing block headers, and the finding's line highlighted and marked.
"""

import io
import re
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from frr.domain.findings import ExcerptLine

#: Pixel scale. Drawn at twice the size it is shown so it stays sharp in print.
SCALE = 2
FONT_SIZE = 11 * SCALE
LINE_HEIGHT = 17 * SCALE
PAD = 8 * SCALE
#: Characters drawn per line; longer lines are cut with an ellipsis.
MAX_CHARS = 120

_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
)
_BOLD_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

BACKGROUND = (251, 252, 254)
GUTTER = (241, 244, 248)
GUTTER_TEXT = (138, 150, 168)
RULE = (221, 227, 234)
TEXT = (30, 41, 59)
HEADER_TEXT = (30, 58, 138)
PROOF_BACKGROUND = (255, 244, 204)
PROOF_GUTTER = (253, 230, 138)
PROOF_TEXT = (124, 45, 18)
MARK = (185, 28, 28)


@lru_cache(maxsize=2)
def _font(bold: bool) -> ImageFont.ImageFont:
    for path in _BOLD_CANDIDATES if bold else _FONT_CANDIDATES:
        if Path(path).exists():
            return ImageFont.truetype(path, FONT_SIZE)
    return ImageFont.load_default(size=FONT_SIZE)


def _clean(text: str) -> str:
    text = _CONTROL.sub(" ", text)
    return text if len(text) <= MAX_CHARS else text[: MAX_CHARS - 1] + "…"


def render_excerpt(lines: list[ExcerptLine], snippet: str | None = None, line: int | None = None) -> bytes:
    """PNG bytes of the excerpt.

    ``snippet`` (at ``line``) stands in when no lines were cut -- a review
    stored before excerpts were recorded, or an encoded export with no
    readable line.
    """
    rows = list(lines) or [ExcerptLine(number=line or 0, text=snippet or "", role="proof")]
    regular, bold = _font(False), _font(True)
    char_width = regular.getlength("M")
    mark = "  ◀ finding"
    numbers = [str(row.number) for row in rows if row.number]
    gutter = int(char_width * max(3, max((len(n) for n in numbers), default=1))) + 2 * PAD
    longest = max(len(_clean(row.text)) + (len(mark) if row.role == "proof" else 0) for row in rows)
    width = gutter + PAD + int(char_width * max(longest, 40)) + 2 * PAD
    height = LINE_HEIGHT * len(rows) + PAD
    image = Image.new("RGB", (width, height), BACKGROUND)
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, gutter, height], fill=GUTTER)
    draw.line([gutter, 0, gutter, height], fill=RULE, width=SCALE)
    for index, row in enumerate(rows):
        top = PAD // 2 + index * LINE_HEIGHT
        baseline = top + (LINE_HEIGHT - FONT_SIZE) // 2
        if row.role == "proof":
            draw.rectangle([gutter, top, width, top + LINE_HEIGHT], fill=PROOF_BACKGROUND)
            draw.rectangle([0, top, gutter, top + LINE_HEIGHT], fill=PROOF_GUTTER)
            draw.rectangle([0, top, 3 * SCALE, top + LINE_HEIGHT], fill=MARK)
        label = str(row.number) if row.number else ("⋯" if row.role == "gap" else "—")
        font = bold if row.role == "proof" else regular
        draw.text(
            (gutter - PAD - font.getlength(label), baseline),
            label,
            font=font,
            fill=PROOF_TEXT if row.role == "proof" else GUTTER_TEXT,
        )
        if row.role == "gap":
            continue
        text = _clean(row.text)
        colour = PROOF_TEXT if row.role == "proof" else HEADER_TEXT if row.role == "header" else TEXT
        draw.text((gutter + PAD, baseline), text, font=font, fill=colour)
        if row.role == "proof":
            draw.text((gutter + PAD + font.getlength(text), baseline), mark, font=bold, fill=MARK)
    draw.rectangle([0, 0, width - 1, height - 1], outline=RULE, width=SCALE)
    buffer = io.BytesIO()
    # A handful of flat colours: a palette image is a fraction of the size.
    image.quantize(colors=32).save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()
