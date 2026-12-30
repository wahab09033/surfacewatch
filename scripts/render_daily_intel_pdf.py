"""Convert a daily cyberspace intel Markdown briefing into a styled PDF via WeasyPrint."""

from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path


def _md_to_html(md_text: str, title: str) -> str:
    lines = md_text.splitlines()
    body_parts: list[str] = []
    in_list = False

    def close_list() -> None:
        nonlocal in_list
        if in_list:
            body_parts.append("</ul>")
            in_list = False

    def inline_fmt(text: str) -> str:
        escaped = html.escape(text)
        escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
        escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
        return escaped

    for raw in lines:
        line = raw.strip()
        if not line:
            close_list()
            continue
        if line.startswith("# "):
            close_list()
            body_parts.append(f"<h1>{inline_fmt(line[2:])}</h1>")
        elif line.startswith("## "):
            close_list()
            body_parts.append(f"<h2>{inline_fmt(line[3:])}</h2>")
        elif line.startswith("### "):
            close_list()
            body_parts.append(f"<h3>{inline_fmt(line[4:])}</h3>")
        elif re.match(r"^(\-|\*|\d+\.)\s+", line):
            if not in_list:
                body_parts.append("<ul>")
                in_list = True
            item = re.sub(r"^(\-|\*|\d+\.)\s+", "", line)
            body_parts.append(f"<li>{inline_fmt(item)}</li>")
        else:
            close_list()
            body_parts.append(f"<p>{inline_fmt(line)}</p>")

    close_list()
    body_html = "\n".join(body_parts)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  @page {{
    size: A4;
    margin: 18mm 16mm;
    @bottom-left {{ content: "SurfaceWatch Daily Cyberspace Briefing"; font-size: 8.5pt; color: #64748b; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 8.5pt; color: #64748b; }}
  }}
  body {{ font-family: "DejaVu Sans", sans-serif; font-size: 10pt; line-height: 1.55; color: #111318; }}
  h1 {{ font-size: 20pt; color: #0f172a; border-top: 3.5pt solid #0d7a5f; padding-top: 10pt; margin: 0 0 12pt; }}
  h2 {{ font-size: 13pt; color: #0d7a5f; border-bottom: 1pt solid #cbd5e1; padding-bottom: 3pt; margin: 16pt 0 8pt; page-break-after: avoid; }}
  h3 {{ font-size: 11pt; color: #1e293b; margin: 12pt 0 4pt; }}
  p {{ margin: 0 0 8pt; }}
  ul {{ margin: 4pt 0 10pt 16pt; padding: 0; }}
  li {{ margin-bottom: 4pt; }}
  code {{ font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; background: #f1f5f9; padding: 1pt 3pt; border-radius: 2pt; }}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: render_daily_intel_pdf.py <path-to-markdown>", file=sys.stderr)
        return 2
    md_path = Path(sys.argv[1]).resolve()
    if not md_path.exists():
        print(f"Markdown file not found: {md_path}", file=sys.stderr)
        return 1

    pdf_path = md_path.with_suffix(".pdf")
    html_doc = _md_to_html(md_path.read_text(encoding="utf-8"), md_path.stem)
    cmd = [
        "docker",
        "exec",
        "-i",
        "surfacewatch-repo-worker-1",
        "python",
        "-c",
        "import sys, weasyprint; data = sys.stdin.buffer.read(); pdf = weasyprint.HTML(string=data.decode('utf-8')).write_pdf(); sys.stdout.buffer.write(pdf)",
    ]
    res = subprocess.run(cmd, input=html_doc.encode("utf-8"), capture_output=True, check=True)
    pdf_path.write_bytes(res.stdout)
    print(f"Generated {pdf_path} ({len(res.stdout)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
