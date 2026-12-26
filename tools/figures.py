"""Capture the page thumbnails and print-resolution figures from the built pages.

Usage, from the repository root, after ``se-explore-sbom build``:

    uv run --no-project --with pillow python tools/figures.py [browser executable]
"""

from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image  # ty: ignore[import-not-found]

EN = Path(__file__).resolve().parents[1] / "docs" / "en"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
SCALE = 3
# view -> [(crop in page pixels, output, width or None for full resolution)]
SHOTS = {
    "copies.html#theme=light": [
        ((40, 560, 1240, 1190), "figures/copies-hash.png", None),
        ((50, 640, 1010, 1180), "assets/copies.png", 960),
    ],
    "copies.html#theme=light&stage=1": [
        ((40, 582, 1240, 1212), "figures/copies-parent.png", None)
    ],
    "copies.html#theme=light&stage=2": [
        ((40, 560, 1240, 1190), "figures/copies-parents-parent.png", None)
    ],
    "shape.html#theme=light": [((40, 258, 1240, 1010), "figures/shape-syft.png", None)],
    "shape.html#theme=light&c=cdx2spdx": [
        ((40, 258, 1240, 1010), "figures/shape-cdx2spdx.png", None),
        ((50, 335, 1188, 975), "assets/shape.png", 960),
    ],
    "field.html#theme=light": [
        ((40, 350, 1240, 1075), "figures/field-registered.png", None)
    ],
    "field.html#theme=light&k=all11": [
        ((40, 350, 1240, 1075), "figures/field-exploratory.png", None),
        ((50, 397, 1230, 1061), "assets/field.png", 960),
    ],
    "worlds.html#theme=light&a=2&w=2": [
        ((40, 880, 1240, 1480), "figures/worlds.png", None),
        ((50, 890, 1108, 1485), "assets/worlds.png", 960),
    ],
}


def main() -> None:
    """Capture every view once and cut the crops from it."""
    browser = sys.argv[1] if len(sys.argv) > 1 else EDGE
    # The browser may still hold its profile when the folder is removed.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        shot = Path(folder) / "shot.png"
        for view, crops in SHOTS.items():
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
                    f"{(EN / page).as_uri()}#{state}",
                ],
                check=True,
                capture_output=True,
            )
            full = Image.open(shot).convert("RGB")
            for box, name, width in crops:
                part = full.crop(tuple(SCALE * x for x in box))
                if width:
                    height = round(part.height * width / part.width)
                    part = part.resize((width, height), Image.Resampling.LANCZOS)
                (EN / name).parent.mkdir(exist_ok=True)
                part.save(EN / name, optimize=True)
                print(name, part.size)


if __name__ == "__main__":
    main()
