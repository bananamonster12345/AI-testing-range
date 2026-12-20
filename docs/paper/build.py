"""Build the paper: docs/paper/paper.md -> paper.html (and paper.pdf if Edge or
Chrome is installed, via its headless print-to-pdf).

    py -m uv run python docs/paper/build.py
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

from markdown_it import MarkdownIt

HERE = Path(__file__).resolve().parent

CSS = """
body { font-family: Georgia, 'Times New Roman', serif; max-width: 46rem; margin: 2rem auto;
       padding: 0 1rem; line-height: 1.5; color: #111; font-size: 11pt; }
h1 { font-size: 1.6rem; line-height: 1.25; margin-bottom: .3rem; }
h2 { font-size: 1.2rem; margin-top: 1.8rem; border-bottom: 1px solid #ccc; }
h3 { font-size: 1.02rem; margin-top: 1.3rem; }
table { border-collapse: collapse; margin: .8rem 0; font-size: 9.5pt; width: 100%; }
th, td { border: 1px solid #bbb; padding: .25rem .4rem; text-align: left; vertical-align: top; }
th { background: #f1f1f1; }
code { font-family: Consolas, monospace; font-size: 9pt; }
pre { background: #f6f6f6; padding: .6rem; overflow-x: auto; }
figure { margin: 1rem 0; text-align: center; }
figure img { max-width: 100%; }
figcaption { font-size: 9.5pt; color: #444; }
@media print { body { margin: 0 auto; } h2 { page-break-after: avoid; } table { page-break-inside: avoid; } }
"""


def browser() -> str | None:
    for c in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
        if Path(c).exists():
            return c
    return shutil.which("msedge") or shutil.which("chromium") or shutil.which("google-chrome")


def main() -> int:
    src = (HERE / "paper.md").read_text(encoding="utf-8")
    src = re.sub(r"\A---\n.*?\n---\n", "", src, flags=re.S)  # YAML front matter
    left = re.findall(r"\{\{[A-Z_]+\}\}", src)
    if left:
        print("unfilled placeholders:", ", ".join(sorted(set(left))), file=sys.stderr)
    body = MarkdownIt("commonmark").enable("table").render(src)
    title = re.search(r"^# (.+)$", src, flags=re.M).group(1)
    html = (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")
    out = HERE / "paper.html"
    out.write_text(html, encoding="utf-8")
    print("wrote", out)
    exe = browser()
    if exe:
        pdf = HERE / "paper.pdf"
        subprocess.run([exe, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={pdf}", out.as_uri()], check=False, timeout=120,
                       capture_output=True)
        print("wrote" if pdf.exists() else "could not write", pdf)
    return 1 if left else 0


if __name__ == "__main__":
    raise SystemExit(main())
