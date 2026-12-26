"""Command line: ``analyze`` reads the pilot, ``build`` writes the pages."""

import argparse
import json
from pathlib import Path

from se_explore_sbom import analyze, build

ROOT = Path(__file__).resolve().parents[2]
PILOT = (
    ROOT.parents[1]
    / "se-pilots"
    / "se-pilot-identity-preservation-supply-chain-software"
)


def main() -> None:
    """Run one command."""
    parser = argparse.ArgumentParser(prog="se-explore-sbom")
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze", help="recompute data/ from the pilot's record")
    a.add_argument("--pilot", type=Path, default=PILOT)
    sub.add_parser("build", help="write docs/en/*.html from data/")
    args = parser.parse_args()
    if args.command == "analyze":
        print(json.dumps(analyze.run(args.pilot, ROOT / "data"), indent=1))
    else:
        for page in build.run(ROOT / "data", ROOT / "docs" / "en"):
            print(page)
