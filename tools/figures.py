"""Capture the page thumbnails and print-resolution figures from the built pages.

Usage, from the repository root, after ``se-explore-sbom build``:

    uv run --no-project --with pillow python tools/figures.py [browser executable]
"""

from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image, ImageChops  # ty: ignore[import-not-found]

EN = Path(__file__).resolve().parents[1] / "docs" / "en"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
SCALE = 3
MARGIN = 16
# output -> page state. A figure is one card with its strip.
FIGURES = {
    "copies-hash": "copies.html#fig=all",
    "copies-parent": "copies.html#fig=all&stage=1",
    "copies-parents-parent": "copies.html#fig=all&stage=2",
    "shape-syft": "shape.html#fig=rounds",
    "shape-cdx2spdx": "shape.html#fig=rounds&c=cdx2spdx",
    "field-registered": "field.html#fig=squares",
    "field-exploratory": "field.html#fig=squares&k=all11",
    "worlds": "worlds.html#fig=pictures&a=2&w=2",
}
# output -> (page state, top of the 16:9 crop in page pixels)
THUMBNAILS = {
    "copies": ("copies.html#fig=all&bare=1", 85),
    "shape": ("shape.html#fig=rounds&bare=1&c=cdx2spdx", 94),
    "field": ("field.html#fig=squares&bare=1&k=all11", 64),
    "worlds": ("worlds.html#fig=pictures&bare=1&a=2&w=2", 20),
}


def capture(browser: str, folder: str, view: str) -> Image.Image:
    """Return one view in the light theme, trimmed to its content."""
    shot = Path(folder) / "shot.png"
    page, _, state = view.partition("#")
    subprocess.run(
        [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            f"--user-data-dir={folder}/profile",
            f"--force-device-scale-factor={SCALE}",
            "--window-size=1280,1900",
            "--virtual-time-budget=4000",
            f"--screenshot={shot}",
            f"{(EN / page).as_uri()}#theme=light&{state}",
        ],
        check=True,
        capture_output=True,
    )
    full = Image.open(shot).convert("RGB")
    blank = Image.new("RGB", full.size, full.getpixel((0, 0)))
    box = ImageChops.difference(full, blank).getbbox()
    if box is None:
        raise RuntimeError(f"nothing drawn: {view}")
    pad = MARGIN * SCALE
    return full.crop((box[0] - pad, max(0, box[1] - pad), box[2] + pad, box[3] + pad))


def main() -> None:
    """Write the figures at full resolution and the thumbnails at 960 by 540."""
    browser = sys.argv[1] if len(sys.argv) > 1 else EDGE
    # The browser may still hold its profile when the folder is removed.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        for name, view in FIGURES.items():
            image = capture(browser, folder, view)
            image.save(EN / "figures" / f"{name}.png", optimize=True)
            print(name, image.size)
        for name, (view, top) in THUMBNAILS.items():
            image = capture(browser, folder, view)
            left, width = 30 * SCALE, image.width - 60 * SCALE
            # A short card is finished in white, without its bottom border.
            bottom = min(top * SCALE + width * 9 // 16, image.height - 24 * SCALE)
            tile = Image.new("RGB", (width, width * 9 // 16), "white")
            tile.paste(image.crop((left, top * SCALE, left + width, bottom)))
            small = tile.resize((960, 540), Image.Resampling.LANCZOS)
            small.save(EN / "assets" / f"{name}.png", optimize=True)
            print(name, small.size)


if __name__ == "__main__":
    main()
