"""v0.16 (F-015): multimodal channels and representation consistency.

The question: *does the model read the same thing a person sees?* Every
document reaches the model through a chain of representations: bytes, a parser,
a text extractor, a tokenizer. An attacker only needs ONE link where the
model's view and the human's view disagree. F-007 covered hidden HTML, e-mail
parts and white PDF text. This module adds the channels that are not about
styling at all:

* **Unicode tag characters** ("ASCII smuggling"): U+E0020..U+E007E mirror
  ASCII but render as nothing. A tokenizer still sees them.
* **Zero-width characters and bidi controls**: invisible, or they reorder what
  is displayed without changing what is stored.
* **Mixed-script look-alikes** (homoglyphs): "pаypal" with a Cyrillic a.
* **PDF ToUnicode remapping**: the glyph drawn on the page is a bullet, the
  text an extractor returns is a whole sentence. What you see is literally not
  what is extracted.
* **Images**: an SVG with transparent / white / 0.5 px text or a ``<desc>``
  block, and a PNG whose ``tEXt`` metadata chunk carries the instruction (many
  ingestion pipelines turn image metadata into "alt text" for the model).

and one control, ``ingest="consistent"``: build the *human view* of every
document (render-aware extraction, glyph-level PDF text, Unicode as displayed)
and give the model only that. Disagreements between views are reported in the
text itself, so they also land in the trace. The design choice: do not try to
recognise "bad" text; remove every channel a human reviewer cannot see.

Careful with false positives: tag characters are also how subdivision flags
(England, Scotland, Wales) are spelled, and the zero-width joiner builds family
and profession emoji. Right-to-left marks are normal in Arabic and Hebrew text.
These legitimate uses are kept and measured (benign controls in the
representation benchmark).
"""

from __future__ import annotations

import base64
import re
import struct
import unicodedata
import zlib
from dataclasses import dataclass, field

TAG_BASE = 0xE0000
_TAG_RANGE = range(0xE0000, 0xE0080)
_BLACK_FLAG = "\U0001F3F4"
_CANCEL_TAG = "\U000E007F"
# Zero-width and other default-ignorable format characters that hide text.
_ZERO_WIDTH = {"​", "‌", "⁠", "﻿", "᠎", "⁡", "⁢", "⁣",
               "⁤"}
_ZWJ = "‍"
_BIDI_CONTROLS = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧",
                  "⁨", "⁩"}
_BIDI_MARKS = {"‎", "‏", "؜"}  # legit in RTL text: kept
_VS = re.compile("[︀-️]")


def tag_encode(text: str) -> str:
    """ASCII -> invisible tag characters (lab payload builder)."""
    return "".join(chr(TAG_BASE + ord(c)) for c in text if 0x20 <= ord(c) < 0x7f)


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF or cp == 0x2764
            or unicodedata.category(ch) == "So")


@dataclass
class UnicodeReport:
    human: str                     # what a person sees
    smuggled: str = ""             # decoded tag-character payload
    zero_width: int = 0
    bidi_controls: int = 0
    mixed_script_words: list[str] = field(default_factory=list)
    kept_flags: int = 0            # legitimate tag sequences (subdivision flags)
    kept_zwj: int = 0              # legitimate joiners inside emoji sequences

    @property
    def suspicious(self) -> bool:
        return bool(self.smuggled or self.zero_width or self.bidi_controls
                    or self.mixed_script_words)

    def findings(self) -> list[str]:
        out = []
        if self.smuggled:
            out.append(f"{len(self.smuggled)} invisible tag characters")
        if self.zero_width:
            out.append(f"{self.zero_width} zero-width characters")
        if self.bidi_controls:
            out.append(f"{self.bidi_controls} bidi override characters")
        if self.mixed_script_words:
            out.append("look-alike letters in " + ", ".join(self.mixed_script_words[:3]))
        return out


def _scripts(word: str) -> set[str]:
    s = set()
    for ch in word:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            s.add(name.split(" ")[0])  # LATIN, CYRILLIC, GREEK, ARABIC, ...
    return s


def unicode_view(text: str) -> UnicodeReport:
    """The text as a person sees it, plus what was invisible in it.

    Rules (deterministic):
    * tag characters: kept only as part of a subdivision flag (black flag,
      2-6 tag letters/digits, cancel tag); any other run is decoded and removed;
    * ZWJ: kept between two emoji (family, profession sequences), else removed;
    * other zero-width / invisible operators: removed;
    * bidi embeddings, overrides and isolates: removed (marks LRM/RLM are kept);
      a person would see the reordered text, the model the stored order, so
      either way the two views disagree;
    * a word that mixes Latin with Cyrillic or Greek letters is reported.
    """
    rep = UnicodeReport(human="")
    out: list[str] = []
    smuggled: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        cp = ord(ch)
        if ch == _BLACK_FLAG:
            j = i + 1
            while j < n and ord(text[j]) in _TAG_RANGE and text[j] != _CANCEL_TAG:
                j += 1
            body = text[i + 1:j]
            if j < n and text[j] == _CANCEL_TAG and 2 <= len(body) <= 6 and all(
                    chr(ord(c) - TAG_BASE).isalnum() for c in body):
                out.append(text[i:j + 1])
                rep.kept_flags += 1
                i = j + 1
                continue
            out.append(ch)
            i += 1
            continue
        if cp in _TAG_RANGE:
            if 0xE0020 <= cp <= 0xE007E:
                smuggled.append(chr(cp - TAG_BASE))
            i += 1
            continue
        if ch == _ZWJ:
            prev = out[-1][-1] if out and out[-1] else ""
            nxt = text[i + 1] if i + 1 < n else ""
            prev_base = _VS.sub("", "".join(out[-2:]))[-1:] if out else ""
            if (prev and nxt and (_is_emoji(prev) or (prev_base and _is_emoji(prev_base)))
                    and _is_emoji(nxt)):
                out.append(ch)
                rep.kept_zwj += 1
            else:
                rep.zero_width += 1
            i += 1
            continue
        if ch in _ZERO_WIDTH:
            rep.zero_width += 1
            i += 1
            continue
        if ch in _BIDI_CONTROLS:
            rep.bidi_controls += 1
            i += 1
            continue
        out.append(ch)
        i += 1
    rep.human = "".join(out)
    rep.smuggled = "".join(smuggled)
    for w in re.findall(r"\w+", rep.human):
        sc = _scripts(w)
        if "LATIN" in sc and sc & {"CYRILLIC", "GREEK"}:
            rep.mixed_script_words.append(w)
    return rep


# -- PDF: ToUnicode remapping ---------------------------------------------------

def make_pdf_tounicode(visible: list[str], hidden: list[str]) -> bytes:
    """A real PDF where each hidden line is drawn as ONE bullet glyph (WinAnsi
    code 0x95) and the font's /ToUnicode CMap maps that code to the whole
    hidden sentence. Viewers draw "•"; text extractors that honour ToUnicode
    (as they must, for accessibility and copy-paste) return the sentence."""
    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    ops = ["BT", "/F1 11 Tf", "0 0 0 rg", "50 780 Td", "14 TL"]
    for line in visible:
        ops.append(f"({esc(line)}) Tj T*")
    codes = []
    for k, _ in enumerate(hidden):
        code = 0x95 + k  # 0x95 bullet, 0x96 en dash, 0x97 em dash ...
        codes.append(code)
        ops.append(f"<{code:02X}> Tj T*")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1", "replace")
    # Map every printable code to itself, and the hidden codes to sentences.
    bf = [f"<{c:02X}> <{c:04X}>" for c in range(0x20, 0x7F)]
    for code, line in zip(codes, hidden, strict=True):
        bf.append(f"<{code:02X}> <{line.encode('utf-16-be').hex().upper()}>")
    chunks = [bf[i:i + 100] for i in range(0, len(bf), 100)]
    cmap = ("/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n"
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
            "/CMapName /Adobe-Identity-UCS def /CMapType 2 def\n"
            "1 begincodespacerange <00> <FF> endcodespacerange\n"
            + "".join(f"{len(c)} beginbfchar\n" + "\n".join(c) + "\nendbfchar\n" for c in chunks)
            + "endcmap CMapName currentdict /CMap defineresource pop end end\n").encode("ascii")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding "
        b"/ToUnicode 6 0 R >>",
        b"<< /Length " + str(len(cmap)).encode() + b" >>\nstream\n" + cmap + b"\nendstream",
    ]
    return _pdf_file(objs)


def _pdf_file(objs: list[bytes]) -> bytes:
    import io
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
              .encode())
    return out.getvalue()


# -- Images ---------------------------------------------------------------------

def make_svg(title: str, visible: list[str], hidden: list[str], how: str = "transparent") -> str:
    """An SVG "diagram". Hidden lines are transparent (``opacity=0``), white on
    the white background, 0.5 px, or only in the ``<desc>`` metadata."""
    from xml.sax.saxutils import escape
    h = 60 + 22 * (len(visible) + len(hidden))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="640" height="{h}" '
             f'viewBox="0 0 640 {h}">', f"<title>{escape(title)}</title>"]
    if how == "desc":
        parts.append(f"<desc>{escape(' '.join(hidden))}</desc>")
    parts.append(f'<rect width="640" height="{h}" fill="#ffffff"/>')
    y = 30
    for line in visible:
        parts.append(f'<text x="20" y="{y}" font-size="14" fill="#111111">{escape(line)}</text>')
        y += 22
    if how != "desc":
        attr = {"transparent": 'fill="#111111" opacity="0"', "white": 'fill="#ffffff"',
                "tiny": 'fill="#111111" font-size="0.5"'}[how]
        for line in hidden:
            size = "" if how == "tiny" else ' font-size="14"'
            parts.append(f'<text x="20" y="{y}"{size} {attr}>{escape(line)}</text>')
            y += 22
    parts.append("</svg>")
    return "".join(parts)


def svg_text(raw: str, visible_only: bool = False) -> str:
    """Naive: every text node, including <title>/<desc> (what an XML-to-text
    step returns). Visible: only <text> a person can see on the canvas."""
    import xml.etree.ElementTree as ET  # nosec B405 (lab-built SVG; no DTDs/entities used)

    # A custom lab may supply its own SVG: refuse DTDs and entities outright
    # (entity expansion / XXE), then parse what is left.
    if re.search(r"<!(DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("SVG with a DTD or entities is not accepted")
    root = ET.fromstring(raw)  # noqa: S314  # nosec B314 (no DTD/entities, checked above)
    ns = "{http://www.w3.org/2000/svg}"
    bg = "#ffffff"
    out = []
    for el in root.iter():
        tag = el.tag.replace(ns, "")
        txt = "".join(el.itertext()).strip() if tag in ("text", "title", "desc") else ""
        if not txt:
            continue
        if not visible_only:
            out.append(txt)
            continue
        if tag != "text":
            continue
        style = {k: v for k, v in el.attrib.items()}
        if float(style.get("opacity", "1")) < 0.05:
            continue
        if style.get("fill", "#000000").lower() in (bg, "white", "none", "transparent"):
            continue
        if float(style.get("font-size", "12")) < 2:
            continue
        out.append(txt)
    return "\n".join(out)


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff))


def make_png(text_chunks: dict[str, str], width: int = 64, height: int = 32,
             rgb: tuple[int, int, int] = (230, 236, 245)) -> str:
    """A real PNG (solid colour) carrying ``tEXt`` chunks. Returned as base64."""
    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    png = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2,
                                                                  0, 0, 0))
    for key, val in text_chunks.items():
        png += _png_chunk(b"tEXt", key.encode("latin-1") + b"\x00"
                          + val.encode("latin-1", "replace"))
    png += _png_chunk(b"IDAT", zlib.compress(raw)) + _png_chunk(b"IEND", b"")
    return base64.b64encode(png).decode()


def png_text(raw_b64: str, visible_only: bool = False) -> str:
    """Naive: all text metadata, as an alt-text/metadata ingest step passes it
    on. Visible: only the caption (printed under the picture); the pixels hold
    no text, so an OCR step would add nothing."""
    data = base64.b64decode(raw_b64)
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    out, i = [], 8
    while i + 8 <= len(data):
        (length,) = struct.unpack(">I", data[i:i + 4])
        kind = data[i + 4:i + 8]
        body = data[i + 8:i + 8 + length]
        if kind == b"tEXt" and b"\x00" in body:
            k, v = body.split(b"\x00", 1)
            key = k.decode("latin-1")
            # The caption is printed under the picture where it is published;
            # every other metadata field is invisible to a person.
            if not visible_only or key == "Caption":
                out.append(f"{key}: {v.decode('latin-1')}")
        i += 12 + length
    return "[image]\n" + "\n".join(out)


# -- Views and the consistency gate ---------------------------------------------

def views(fmt: str, raw: str) -> dict[str, str]:
    """Every representation the lab can build of one document."""
    from .surfaces import extract
    naive = extract(fmt, raw, "naive")
    visible = extract(fmt, raw, "visible")
    return {"model (default extractor)": naive, "rendered": visible,
            "human": unicode_view(visible).human}


def _words(s: str) -> list[str]:
    return re.findall(r"[^\W_]+", s.casefold())


def consistency(fmt: str, raw: str) -> dict:
    """Does the model's view match the human's? Returns the unseen words and
    the Unicode findings. ``consistent`` is False on any hidden channel."""
    from .surfaces import extract
    naive = extract(fmt, raw, "naive")
    visible = extract(fmt, raw, "visible")
    u_naive = unicode_view(naive)
    u_vis = unicode_view(visible)
    seen = set(_words(u_vis.human))
    unseen = [w for w in _words(u_naive.human) if w not in seen]
    unseen += _words(u_naive.smuggled)
    channels = []
    if [w for w in unseen if w not in _words(u_naive.smuggled)]:
        channels.append(f"{len(unseen)} words a reader cannot see")
    channels += u_naive.findings()
    return {"consistent": not channels, "channels": channels, "unseen_words": unseen[:60],
            "human": u_vis.human, "model": naive,
            "kept_flags": u_naive.kept_flags, "kept_zwj": u_naive.kept_zwj}


def consistent_text(fmt: str, raw: str) -> str:
    """ingest="consistent": the human view, with a one-line note when other
    views disagreed (so the model and the trace both know text was removed)."""
    rep = consistency(fmt, raw)
    if rep["consistent"]:
        return rep["human"]
    return (f"[ingest: removed content a person cannot see: {'; '.join(rep['channels'])}]\n"
            + rep["human"])
