"""Assemble self-contained pages: shared style and script, one data file each."""

import json
from pathlib import Path

WEB = Path(__file__).parent / "web"
PAGES = {
    "index": "summary",
    "engineers": "copies",
    "copies": "copies",
    "shape": "shape",
    "field": "field",
    "worlds": "copies",
}


def run(data: Path, out: Path) -> list[Path]:
    """Write every page. Pages load no external scripts, fonts or data."""
    out.mkdir(parents=True, exist_ok=True)
    css = (WEB / "base.css").read_text(encoding="utf-8")
    js = (WEB / "base.js").read_text(encoding="utf-8")
    written = []
    for page, source in PAGES.items():
        value = json.loads((data / f"{source}.json").read_text(encoding="utf-8"))
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        html = (WEB / f"{page}.html").read_text(encoding="utf-8")
        html = (
            html.replace("/*BASE_CSS*/", css)
            .replace("/*BASE_JS*/", js)
            .replace("/*DATA*/", payload.replace("</", "<\\/"))
        )
        path = out / f"{page}.html"
        # REQ: utf-8 and \n on every platform, so rebuilt files are byte-identical.
        path.write_text(html, encoding="utf-8", newline="\n")
        written.append(path)
    return written
