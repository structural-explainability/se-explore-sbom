"""The refinement pairs only what every structure-keeping correspondence must pair."""

import random

from se_explore_sbom.documents import Component, Document
from se_explore_sbom.refine import determined, refine


def _document(size: int, edges: set, order: list[int], hashes: list[str]) -> Document:
    """Build a document whose component ``order[i]`` plays the part of ``i``."""
    parts = [""] * size
    for i, h in enumerate(hashes):
        parts[order[i]] = h
    return Document(
        [
            Component("", "", "", None, frozenset({("H", h)} if h else ()))
            for h in parts
        ],
        Component("", "", "", None, frozenset()),
        depends={(order[a], order[b]) for a, b in edges},
    )


def _pairs(a: Document, b: Document) -> dict[int, int]:
    return determined(
        refine(a, b, algorithms={"H"}, contains=False, depends=True, product=False)[-1]
    )


def test_kept_structure_never_yields_a_wrong_pair() -> None:
    rng = random.Random(7)
    found = 0
    for _ in range(400):
        n = rng.randint(2, 14)
        edges = {
            (rng.randrange(n), rng.randrange(n)) for _ in range(rng.randint(0, 2 * n))
        }
        hashes = [rng.choice(["", "x", "y"]) for _ in range(n)]
        order = rng.sample(range(n), n)
        source = _document(n, edges, list(range(n)), hashes)
        pairs = _pairs(source, _document(n, edges, order, hashes))
        assert all(order[a] == b for a, b in pairs.items())
        found += len(pairs)
    assert found > 500


def test_moved_subtrees_can_mislead() -> None:
    """If the converter breaks the assumption, a unique answer can be wrong."""
    hashes = ["p", "q", "copy", "copy"]
    kept = _document(4, {(0, 2), (1, 3)}, [0, 1, 2, 3], hashes)
    moved = _document(4, {(0, 3), (1, 2)}, [0, 1, 2, 3], hashes)
    assert _pairs(kept, moved)[2] == 3


def test_interchangeable_components_stay_open() -> None:
    twin = _document(3, {(0, 1), (0, 2)}, [0, 1, 2], ["", "", ""])
    assert _pairs(twin, twin) == {0: 0}
