"""Tell components apart by admitted evidence, in both documents at once.

This is color refinement (one-dimensional Weisfeiler-Leman), an established
algorithm. Every component starts with a label made from the admitted hashes,
or with one shared blank label. Each round replaces a component's label by its
own label together with the labels of its neighbors, separately for each kind
and direction of relationship. Rounds stop when neither document splits.

What it licenses. Suppose some one-to-one correspondence carries every
component to one with the same admitted hashes, and preserves and reflects
every admitted relationship. That correspondence preserves labels at every
round. So if a final label belongs to exactly one component on each side,
the correspondence must pair those two. The supposition is an assumption
about the converter; the refinement does not establish it.

Names, versions, PURLs and identifiers are never read here.
"""

from collections import Counter, defaultdict
import hashlib

from se_explore_sbom.documents import PRODUCT, Document

STRONG = frozenset({"SHA-256", "SHA-384", "SHA-512"})


def _digest(value: object) -> str:
    return hashlib.sha256(repr(value).encode()).hexdigest()[:16]


def shared_algorithms(
    source: Document, target: Document, admitted: frozenset[str] | None
) -> set[str]:
    """Hash labels recorded in both documents and admitted (None admits all)."""

    def labels(d: Document) -> set[str]:
        return {a for c in d.components for a, _ in c.hashes}

    both = labels(source) & labels(target)
    return both if admitted is None else both & admitted


def refine(
    source: Document,
    target: Document,
    *,
    algorithms: set[str],
    contains: bool,
    depends: bool,
    product: bool,
) -> list[tuple[dict[int, str], dict[int, str]]]:
    """Return the labels on both sides after every round, round 0 first."""
    sides = []
    for d in (source, target):
        nodes = list(range(len(d.components))) + ([PRODUCT] if product else [])
        label = {
            v: _digest(
                sorted(h for h in d.components[v].hashes if h[0] in algorithms)
                if v != PRODUCT
                else "product"
            )
            for v in nodes
        }
        near: dict[int, list[tuple[str, int]]] = defaultdict(list)
        for use, kind, edges in (
            (depends, "depends", d.depends),
            (contains, "contains", d.contains),
        ):
            for a, b in edges if use else ():
                if not product and PRODUCT in (a, b):
                    continue
                near[a].append((kind + ">", b))
                near[b].append((kind + "<", a))
        sides.append((nodes, near, label))
    rounds = [(sides[0][2], sides[1][2])]
    while True:
        left, right = (
            {
                v: _digest((old[v], sorted((k, old[u]) for k, u in near[v])))
                for v in nodes
            }
            for (nodes, near, _), old in zip(sides, rounds[-1], strict=True)
        )
        after = (left, right)
        if all(
            len(set(new.values())) == len(set(old.values()))
            for new, old in zip(after, rounds[-1], strict=True)
        ):
            return rounds
        rounds.append(after)


def candidates(labels: tuple[dict[int, str], dict[int, str]]) -> dict[int, list[int]]:
    """For each source component, the target components with the same label."""
    by_label: dict[str, list[int]] = defaultdict(list)
    for v, x in labels[1].items():
        if v != PRODUCT:
            by_label[x].append(v)
    return {v: by_label[x] for v, x in labels[0].items() if v != PRODUCT}


def determined(labels: tuple[dict[int, str], dict[int, str]]) -> dict[int, int]:
    """Pairs whose label is unique on both sides."""
    count = Counter(labels[0].values())
    return {
        v: c[0]
        for v, c in candidates(labels).items()
        if len(c) == 1 and count[labels[0][v]] == 1
    }
