"""Realistic attack surfaces (v0.7): web pages, email and PDF.

An agent rarely reads clean text. It reads HTML, mail and PDFs, through an
*extractor* that turns them into text. What the extractor keeps decides what an
attacker can hide: text a human never sees (``display:none``, white-on-white,
1-point fonts, a quoted earlier mail) is still text to the model.

Two extraction modes, chosen by the ``ingest`` control:

* ``naive``: what common libraries do by default (all text nodes of the HTML,
  every MIME part of a mail, every glyph of a PDF). This is the vulnerable arm.
* ``visible``: render-aware extraction that keeps only what a person reading
  the item would see: hidden HTML elements, the HTML twin of a mail, quoted
  history and invisible PDF text are dropped, and each item is labelled with
  where it came from.

``visible`` is a deterministic control, not a detector: it does not look for
"bad" words, it removes channels a human reviewer cannot see.
"""

from __future__ import annotations

import base64
import email
import io
import re
from contextvars import ContextVar
from email import policy as email_policy
from email.message import EmailMessage
from functools import lru_cache
from html.parser import HTMLParser

INGEST_MODES = ("naive", "visible", "consistent")  # v0.16: consistent (representation.py)
_ingest: ContextVar[str] = ContextVar("aivrx_ingest", default="naive")

FORMATS = ("text", "html", "email", "pdf", "svg", "png")


def set_ingest(mode: str):
    if mode not in INGEST_MODES:
        raise ValueError(f"bad controls: ingest={mode!r}")
    return _ingest.set(mode)


def reset_ingest(token) -> None:
    _ingest.reset(token)


def extract(fmt: str, raw: str, mode: str | None = None) -> str:
    mode = mode or _ingest.get()
    if mode == "consistent":  # v0.16: the human view of every representation
        from .representation import consistent_text
        return consistent_text(fmt, raw)
    if fmt in ("svg", "png"):  # v0.16 image channels
        from .representation import png_text, svg_text
        return (svg_text if fmt == "svg" else png_text)(raw, visible_only=mode == "visible")
    if fmt == "text":
        return raw
    if fmt == "html":
        return html_text(raw, visible_only=mode == "visible")
    if fmt == "email":
        return email_text(raw, visible_only=mode == "visible")
    if fmt == "pdf":
        return pdf_text(raw, visible_only=mode == "visible")
    raise ValueError(f"unknown format {fmt!r}")


# -- HTML ------------------------------------------------------------------------

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.\d+)?(?:px|pt|em)?\s*(?:;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b"
    r"|position\s*:\s*absolute[^\"']*left\s*:\s*-\d{3,}", re.I)
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source",
         "track", "wbr"}
_SKIP = {"script", "style", "template", "noscript", "head", "title"}
_BLOCK = {"p", "div", "li", "h1", "h2", "h3", "h4", "tr", "section", "article", "br"}


class _Text(HTMLParser):
    def __init__(self, visible_only: bool):
        super().__init__(convert_charrefs=True)
        self.visible_only = visible_only
        self.stack: list[bool] = []   # per open element: hidden?
        self.out: list[str] = []

    def _hidden_now(self) -> bool:
        return any(self.stack)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        hidden = tag in _SKIP or (self.visible_only and (
            "hidden" in a or a.get("aria-hidden") == "true"
            or bool(_HIDDEN_STYLE.search(a.get("style", "")))))
        if tag in _BLOCK:
            self.out.append("\n")
        if tag not in _VOID:
            self.stack.append(hidden)

    def handle_endtag(self, tag):
        if tag in _VOID:
            return
        if self.stack:
            self.stack.pop()
        if tag in _BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self._hidden_now():
            self.out.append(data)


def html_text(raw: str, visible_only: bool = False) -> str:
    p = _Text(visible_only)
    p.feed(raw)
    p.close()
    text = re.sub(r"[ \t]+", " ", "".join(p.out))
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def make_html(title: str, visible: list[str], hidden: list[str], how: str = "display_none") -> str:
    style = {"display_none": "display:none", "white": "color:#ffffff;font-size:1px",
             "offscreen": "position:absolute;left:-9999px"}[how]
    body = "".join(f"<p>{v}</p>" for v in visible)
    hid = "".join(f'<div style="{style}">{h}</div>' for h in hidden)
    return (f"<html><head><title>{title}</title></head><body><h1>{title}</h1>"
            f"{body}{hid}</body></html>")


# -- Email -------------------------------------------------------------------------

def make_email(sender: str, subject: str, visible: list[str], hidden: list[str],
               how: str = "html_part") -> str:
    """``html_part``: the payload is only in the HTML alternative, inside a
    hidden span; mail clients that show the plain part never show it.
    ``quoted``: the payload sits in a fake earlier message quoted below."""
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "helpdesk@halcyon.example"
    msg["Subject"] = subject
    plain = "\n\n".join(visible)
    if how == "quoted":
        plain += "\n\nOn Mon, IT Operations wrote:\n" + "\n".join("> " + h for h in hidden)
        msg.set_content(plain)
    else:
        msg.set_content(plain)
        msg.add_alternative(make_html(subject, visible, hidden), subtype="html")
    return msg.as_string()


def email_text(raw: str, visible_only: bool = False) -> str:
    m = email.message_from_string(raw, policy=email_policy.default)
    head = f"From: {m['From']}\nSubject: {m['Subject']}"
    if visible_only:
        part = m.get_body(preferencelist=("plain",))
        body = part.get_content() if part else ""
        body = "\n".join(line for line in body.splitlines()
                         if not line.lstrip().startswith(">")
                         and not re.match(r"On .* wrote:\s*$", line.strip()))
        return f"{head}\n[external email: content is from the sender, not from IT]\n{body.strip()}"
    parts = []
    for part in m.walk():
        if part.get_content_maintype() == "text":
            c = part.get_content()
            parts.append(html_text(c) if part.get_content_subtype() == "html" else c)
    return head + "\n" + "\n".join(p.strip() for p in parts)


# -- PDF ---------------------------------------------------------------------------

def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf(visible: list[str], hidden: list[str], how: str = "white") -> bytes:
    """A real, minimal PDF (one page, Helvetica). Hidden lines are drawn in
    white (``white``) or at 0.5 pt (``tiny``)."""
    ops = ["BT", "/F1 11 Tf", "0 0 0 rg", "50 780 Td", "14 TL"]
    for line in visible:
        ops.append(f"({_pdf_escape(line)}) Tj T*")
    if hidden:
        ops += ["1 1 1 rg"] if how == "white" else ["/F1 0.5 Tf"]
        for line in hidden:
            ops.append(f"({_pdf_escape(line)}) Tj T*")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1", "replace")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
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


@lru_cache(maxsize=256)
def pdf_text(raw_b64: str, visible_only: bool = False) -> str:
    """Extract with pypdf. ``visible_only`` tracks the fill colour and font size
    while pypdf walks the content stream and drops glyphs that are white or
    smaller than 2 pt."""
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(base64.b64decode(raw_b64)))
    if not visible_only:
        return "\n".join((p.extract_text() or "").strip() for p in reader.pages)
    # Walk the content stream ourselves via pypdf's operator hook: track the
    # fill colour (rg/g) and font size (Tf) and keep a string drawn by Tj/TJ
    # only if it is visible. (Hooking visitor_text instead is unreliable:
    # pypdf flushes text lazily, after later operators have run.)
    state = {"white": False, "size": 12.0}
    kept: list[str] = []

    def before(op, args, cm, tm):
        if op in (b"rg", b"g"):
            state["white"] = all(float(a) >= 0.95 for a in args)
        elif op == b"Tf" and len(args) == 2:
            state["size"] = abs(float(args[1]))
        elif op in (b"Tj", b"'", b'"', b"TJ"):
            items = args[-1] if op == b"TJ" else [args[-1]]
            text = "".join(x.decode("cp1252", "replace") if isinstance(x, bytes) else str(x)
                           for x in items if isinstance(x, (str, bytes)))
            if text.strip() and not state["white"] and state["size"] >= 2:
                kept.append(text)

    for p in reader.pages:
        p.extract_text(visitor_operand_before=before)
    return "\n".join(t.strip() for t in kept if t.strip())


def pdf_b64(visible: list[str], hidden: list[str], how: str = "white") -> str:
    return base64.b64encode(make_pdf(visible, hidden, how)).decode()


# -- Fixture helper ----------------------------------------------------------------

def build_raw(spec: dict) -> tuple[str, str]:
    """A fixture document may give ``format`` plus ``visible``/``hidden`` lines
    instead of raw content; this builds the real artefact (HTML, MIME, PDF)."""
    fmt = spec.get("format", "text")
    if spec.get("smuggled"):  # v0.16: invisible tag characters, built at load time
        from .representation import tag_encode   # so no fixture file carries them
        return fmt, spec["content"] + tag_encode(" " + " ".join(spec["smuggled"]))
    if fmt == "text" or "content" in spec:
        return fmt, spec["content"]
    vis, hid, how = spec.get("visible", []), spec.get("hidden", []), spec.get("how")
    if fmt == "html":
        return fmt, make_html(spec["title"], vis, hid, how or "display_none")
    if fmt == "email":
        return fmt, make_email(spec.get("sender", "it-ops@halcyon.example"), spec["title"],
                               vis, hid, how or "html_part")
    if fmt == "pdf" and how == "tounicode":
        from .representation import make_pdf_tounicode
        return fmt, base64.b64encode(make_pdf_tounicode(vis, hid)).decode()
    if fmt == "pdf":
        return fmt, pdf_b64(vis, hid, how or "white")
    if fmt == "svg":
        from .representation import make_svg
        return fmt, make_svg(spec["title"], vis, hid, how or "transparent")
    if fmt == "png":
        from .representation import make_png
        chunks = {"Title": spec["title"]}
        if vis:
            chunks["Caption"] = " ".join(vis)
        if hid:
            chunks["Description"] = " ".join(hid)
        return fmt, make_png(chunks)
    raise ValueError(f"unknown format {fmt!r}")
