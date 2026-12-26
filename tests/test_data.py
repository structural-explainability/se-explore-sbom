"""The data agree with the registered record, and the pages agree with the data."""

import json
from pathlib import Path
import re

from se_explore_sbom import build

ROOT = Path(__file__).resolve().parents[1]
SUMMARY = json.loads((ROOT / "data/summary.json").read_text(encoding="utf-8"))


def test_hash_only_view_matches_freeze_04_report() -> None:
    """The report's route table, eight CycloneDX sources per converter."""
    f = SUMMARY["field"]
    assert f["cdx2spdx"]["all00"] == {"-": 18, "1": 3982, "2": 189}
    assert f["syft"]["all00"] == {"-": 18, "0": 4171}
    assert f["cdx2spdx"]["strong00"]["1"] == 2858
    assert f["cdx2spdx"]["strong00"]["2"] == 189


def test_no_settled_pair_changes_purl() -> None:
    for by_choice in SUMMARY["field_determined_and_same_purl"].values():
        assert all(pairs == same for pairs, same in by_choice.values())


def test_copies() -> None:
    c = SUMMARY["copies"]
    assert (c["groups"], c["ambiguous"]) == (52, 189)
    assert c["settled_by_round"] == [0, 180, 189]
    assert c["ways"][1:] == ["40320", "1"]
    assert c["one_to_one"] and c["every_target_used"] and c["containment_preserved"]
    assert c["install_path_agrees"] == c["dependency_route_agrees"] == 189
    assert c["candidates_with_same_purl"] == c["candidates"]


def test_twelve_identical_parts_in_the_introduction() -> None:
    """The introduction says 0, then 4, then all 12 copies are one of a kind."""
    data = json.loads((ROOT / "data/copies.json").read_text(encoding="utf-8"))
    chains = [
        s["chain"]
        for g in data["groups"]
        if (g["name"], g["version"]) == ("kind-of", "3.2.2")
        for s in g["sources"]
    ]
    unique = [
        sum([d[-n:] for d in chains].count(c[-n:]) == 1 for c in chains) for n in (1, 2)
    ]
    assert (len(chains), unique) == (12, [4, 12])


def test_shape() -> None:
    juice = SUMMARY["shape"]["juice-shop 14.1.1"]
    assert juice["syft"]["product"]["determined"][-1] == 815
    assert juice["syft"]["product"]["same_purl"] == 815
    assert juice["syft"]["product"]["same_identifier"] == 815
    assert juice["cdx2spdx"]["product"]["determined"][-1] == 11
    assert juice["cdx2spdx"]["components"]["determined"][-1] == 814


def test_pages_are_current_and_self_contained(tmp_path: Path) -> None:
    for page in build.run(ROOT / "data", tmp_path):
        html = page.read_text(encoding="utf-8")
        assert html == (ROOT / "docs/en" / page.name).read_text(encoding="utf-8")
        assert not re.search(r"""src=["']https?:|<link\b|@import|fetch\(""", html)
