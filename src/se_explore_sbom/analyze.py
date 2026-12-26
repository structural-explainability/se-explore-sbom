"""Compute the evidence files under ``data/`` from the pilot's preserved record."""

from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
import subprocess
from typing import Any

from se_explore_sbom.documents import PRODUCT, Document, read_cyclonedx, read_spdx
from se_explore_sbom.refine import (
    STRONG,
    candidates,
    determined,
    refine,
    shared_algorithms,
)

NAMES = {
    "gen-cyclonedx-9dcf635da297": "example-app 1.0.0",
    "gen-cyclonedx-001a52237a69": "proton-bridge 1.6.3",
    "gen-cyclonedx-9179c4025ab4": "proton-bridge 1.8.0",
    "gen-cyclonedx-f1c2f23c4645": "juice-shop 11.1.2",
    "gen-cyclonedx-0fc86e0249ef": "juice-shop 14.1.1",
    "gen-cyclonedx-2e4891eb0992": "lhc-vdm-editor 0.0.1",
    "gen-cyclonedx-445136956fe1": "keycloak 10.0.2",
    "gen-cyclonedx-a2e17be40185": "protonmail-web 4.0.0",
}
JUICE = "gen-cyclonedx-0fc86e0249ef"
CONVERTERS = ("cdx2spdx", "syft")
HASHES = ("none", "all", "strong")
# One character per component in the field view.
ONE, SEVERAL, NONE, SILENT = "1", "2", "0", "-"
FROZEN = {
    "authorized": ONE,
    "ambiguous": SEVERAL,
    "no_matching_target": NONE,
    "no_source_anchor": SILENT,
}


def write_json(path: Path, value: object) -> None:
    """Write compact JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
    # REQ: utf-8 and \n on every platform, so rebuilt files are byte-identical.
    path.write_text(text, encoding="utf-8", newline="\n")


class Pilot:
    """The preserved inputs and results of the supply-chain pilot, read only."""

    def __init__(self, root: Path) -> None:
        """Locate the pilot and load the Freeze 04 reference classifications."""
        self.root = root
        gen = root / "generalization"
        self.documents: dict[str, dict[str, Document]] = {}
        for study in NAMES:
            source = read_cyclonedx(gen / "sources" / f"{study}.cdx.json")
            self.documents[study] = {"source": source} | {
                c: read_spdx(
                    gen / "results" / study / c / "target.spdx.json", source.product
                )
                for c in CONVERTERS
            }
        reference = root / "comparison/results/freeze_04/reference.json"
        self.frozen = {
            r["route_id"]: r
            for r in json.loads(reference.read_text(encoding="utf-8"))["routes"]
        }
        self.commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def provenance(self) -> dict:
        """Where the inputs came from."""
        return {
            "pilot": "se-pilot-identity-preservation-supply-chain-software",
            "pilot_commit": self.commit,
            "input_sha256": {
                f"{s}/{k}": d.sha256
                for s, docs in self.documents.items()
                for k, d in docs.items()
            },
        }


def rounds_for(pilot: Pilot, study: str, converter: str, **kw: Any) -> list:
    """Refine one route."""
    docs = pilot.documents[study]
    return refine(docs["source"], docs[converter], **kw)


def same_purl(source: Document, target: Document, pairs: dict[int, int]) -> int:
    """How many pairs record the same PURL string."""
    return sum(
        source.components[a].purl == target.components[b].purl for a, b in pairs.items()
    )


# === Field: what the admitted evidence settles, across the corpus ===


def among_components(edges: set[tuple[int, int]]) -> bool:
    """Whether a document records this relationship between two components."""
    return any(PRODUCT not in e for e in edges)


def field(pilot: Pilot) -> dict:
    """Status of every component on both converters under twelve choices of evidence."""
    out = []
    for study, docs in pilot.documents.items():
        source = docs["source"]
        entry: dict = {
            "id": study,
            "name": NAMES[study],
            "components": [f"{c.name}@{c.version}" for c in source.components],
            "algorithms": [sorted({a for a, _ in c.hashes}) for c in source.components],
            "routes": {},
        }
        for converter in CONVERTERS:
            target = docs[converter]
            frozen = pilot.frozen[f"{study}--{converter}"]["records"]
            status: dict[str, str] = {}
            purl: dict[str, list[int]] = {}
            can_contain = among_components(source.contains) and among_components(
                target.contains
            )
            can_depend = among_components(source.depends) and among_components(
                target.depends
            )
            linked_c = {v for e in source.contains for v in e if can_contain}
            linked_d = {
                v for e in source.depends if PRODUCT not in e for v in e if can_depend
            }
            for h in HASHES:
                algorithms = (
                    set()
                    if h == "none"
                    else shared_algorithms(
                        source, target, None if h == "all" else STRONG
                    )
                )
                for c in (0, 1):
                    for d in (0, 1):
                        key = f"{h}{c}{d}"
                        labels = refine(
                            source,
                            target,
                            algorithms=algorithms,
                            contains=bool(c and can_contain),
                            depends=bool(d and can_depend),
                            product=False,
                        )[-1]
                        pairs = determined(labels)
                        cand = candidates(labels)
                        purl[key] = [
                            len(pairs),
                            same_purl(source, target, pairs),
                        ]
                        if not c and not d and h != "none":
                            # The registered classification, not a recomputation.
                            arm = "baseline" if h == "all" else "restricted"
                            status[key] = "".join(
                                FROZEN[r[arm]["classification"]] for r in frozen
                            )
                            assert status[key].count(ONE) == len(pairs)
                            continue
                        chars = []
                        for v, comp in enumerate(source.components):
                            if (
                                not any(a in algorithms for a, _ in comp.hashes)
                                and not (c and v in linked_c)
                                and not (d and v in linked_d)
                            ):
                                chars.append(SILENT)
                            elif v in pairs:
                                chars.append(ONE)
                            else:
                                chars.append(SEVERAL if cand[v] else NONE)
                        status[key] = "".join(chars)
            entry["routes"][converter] = {
                "status": status,
                "purl": purl,
                "records": {
                    "hashes": sum(bool(x.hashes) for x in target.components),
                    "contains": sum(PRODUCT not in e for e in target.contains),
                    "depends": sum(PRODUCT not in e for e in target.depends),
                    "product_depends": sum(PRODUCT in e for e in target.depends),
                    "path": sum(bool(x.path) for x in target.components),
                    "purl": len(target.components),
                    "count": len(target.components),
                },
            }
        entry["records"] = {
            "hashes": sum(bool(x.hashes) for x in source.components),
            "contains": len(source.contains),
            "depends": sum(PRODUCT not in e for e in source.depends),
            "product_depends": sum(PRODUCT in e for e in source.depends),
            "path": sum(bool(x.path) for x in source.components),
            "purl": sum(bool(x.purl) for x in source.components),
            "count": len(source.components),
        }
        out.append(entry)
    out.sort(key=lambda e: -len(e["components"]))
    return {"provenance": pilot.provenance(), "sources": out}


# === Copies: 52 groups of identical packages ===


def matchings(options: list[list[int]]) -> int:
    """Count one-to-one assignments that use each option at most once."""
    counts = {0: 1}
    slots = {t: 1 << k for k, t in enumerate(sorted({t for o in options for t in o}))}
    for choice in options:
        after: dict[int, int] = defaultdict(int)
        for used, n in counts.items():
            for t in choice:
                if not used & slots[t]:
                    after[used | slots[t]] += n
        counts = after
    return sum(counts.values())


def copies(pilot: Pilot) -> dict:
    """Narrow hash-identical copies by containment, one level at a time."""
    docs = pilot.documents[JUICE]
    source, target = docs["source"], docs["cdx2spdx"]
    s_parent = {b: a for a, b in source.contains}
    t_parent = {b: a for a, b in target.contains}
    options = {
        v: [w for w, t in enumerate(target.components) if s.hashes & t.hashes]
        for v, s in enumerate(source.components)
    }
    settled = {v: o[0] for v, o in options.items() if len(o) == 1}
    groups: dict[tuple[int, ...], list[int]] = defaultdict(list)
    for v, o in options.items():
        if len(o) > 1:
            groups[tuple(o)].append(v)
    stages = [dict(options)]
    while True:
        now = dict(stages[-1])
        new = {}
        for v, o in now.items():
            if len(o) > 1 and s_parent.get(v) in settled:
                now[v] = [w for w in o if t_parent.get(w) == settled[s_parent[v]]]
                if len(now[v]) == 1:
                    new[v] = now[v][0]
        if not new:
            break
        settled |= new
        stages.append(now)

    def chain(v: int, doc: Document, parent: dict[int, int]) -> list[str]:
        names = []
        while v in parent:
            v = parent[v]
            names.append(f"{doc.components[v].name}@{doc.components[v].version}")
        return names[::-1]

    ways = [
        math.prod(matchings([s[v] for v in g]) for g in groups.values()) for s in stages
    ]
    out: list[dict[str, Any]] = []
    for targets, members in groups.items():
        first = source.components[members[0]]
        out.append(
            {
                "name": first.name,
                "version": first.version,
                "purl": first.purl,
                "sha512": next(iter(first.hashes))[1],
                "sources": [
                    {
                        "ref": source.components[v].ref,
                        "path": source.components[v].path,
                        "chain": chain(v, source, s_parent),
                        "options": [[targets.index(w) for w in s[v]] for s in stages],
                    }
                    for v in members
                ],
                "targets": [
                    {
                        "ref": target.components[w].ref,
                        "path": target.components[w].path,
                        "purl": target.components[w].purl,
                        "chain": chain(w, target, t_parent),
                    }
                    for w in targets
                ],
                "ways": [str(matchings([s[v] for v in members])) for s in stages],
            }
        )
    out.sort(key=lambda g: (-len(g["sources"]), g["name"]))
    by_dependency = determined(
        refine(
            source,
            target,
            algorithms={"SHA-512"},
            contains=False,
            depends=True,
            product=False,
        )[-1]
    )
    ambiguous = [v for g in groups.values() for v in g]
    return {
        "provenance": pilot.provenance(),
        "groups": out,
        "ways": [str(w) for w in ways],
        "checks": {
            "components": len(source.components),
            "ambiguous": len(ambiguous),
            "candidates_with_same_purl": sum(
                source.components[v].purl == target.components[w].purl
                for v in ambiguous
                for w in options[v]
            ),
            "candidates": sum(len(options[v]) for v in ambiguous),
            "settled_by_round": [
                sum(len(s[v]) == 1 for v in ambiguous) for s in stages
            ],
            "one_to_one": len(set(settled.values())) == len(settled),
            "every_target_used": len(settled) == len(target.components),
            "install_path_agrees": sum(
                source.components[v].path == target.components[settled[v]].path
                for v in ambiguous
            ),
            "install_path_agrees_authorized": sum(
                source.components[v].path == target.components[w].path
                for v, w in settled.items()
                if v not in ambiguous
            ),
            "containment_preserved": {
                (settled[a], settled[b]) for a, b in source.contains
            }
            == target.contains,
            "containment_edges": len(source.contains),
            "dependency_route_agrees": sum(
                by_dependency.get(v) == settled[v] for v in ambiguous
            ),
        },
    }


# === Shape: components told apart by their relationships alone ===


def plain(text: str) -> str:
    """Letters, digits and dots only, to compare identifiers across formats."""
    return re.sub(r"[^A-Za-z0-9.]", "", text)


def shape(pilot: Pilot) -> dict:
    """Refine by dependency edges only, with and without the product's own edges."""
    out = []
    for study, docs in pilot.documents.items():
        source = docs["source"]
        if not source.depends:
            continue
        entry: dict = {
            "id": study,
            "name": NAMES[study],
            "source": {
                "names": [f"{c.name}@{c.version}" for c in source.components],
                "depends": sorted(source.depends),
            },
            "routes": {},
        }
        for converter in CONVERTERS:
            target = docs[converter]
            views: dict[str, dict[str, Any]] = {}
            for product in (False, True):
                rounds = rounds_for(
                    pilot,
                    study,
                    converter,
                    algorithms=set(),
                    contains=False,
                    depends=True,
                    product=product,
                )
                number: dict[str, int] = {}
                views["product" if product else "components"] = {
                    # Per round, the class number of each component. The product
                    # is left out: it is given, not told apart.
                    "source": [
                        [
                            number.setdefault(r[0][v], len(number))
                            for v in range(len(source.components))
                        ]
                        for r in rounds
                    ],
                    "target": [
                        [
                            number.setdefault(r[1][v], len(number))
                            for v in range(len(target.components))
                        ]
                        for r in rounds
                    ],
                }
                # A component with no recorded edge offers no evidence, even if
                # it is the only one.
                linked = {
                    v for e in source.depends if product or PRODUCT not in e for v in e
                }
                by_round = [
                    {a: b for a, b in determined(r).items() if a in linked}
                    for r in rounds
                ]
                pairs = by_round[-1]
                views["product" if product else "components"] |= {
                    "linked": len(linked - {PRODUCT}),
                    "determined": [len(q) for q in by_round],
                    "same_purl_by_round": [
                        same_purl(source, target, q) for q in by_round
                    ],
                    "same_purl": same_purl(source, target, pairs),
                    "same_identifier": sum(
                        plain(target.components[b].ref).endswith(
                            plain(source.components[a].ref)
                        )
                        for a, b in pairs.items()
                    ),
                }
            entry["routes"][converter] = {
                "names": [f"{c.name}@{c.version}" for c in target.components],
                "depends": sorted(target.depends),
                "views": views,
                "hash_authorized": sum(
                    r["baseline"]["classification"] == "authorized"
                    for r in pilot.frozen[f"{study}--{converter}"]["records"]
                ),
            }
        out.append(entry)
    out.sort(key=lambda e: -len(e["source"]["names"]))
    return {"provenance": pilot.provenance(), "sources": out}


def summary(f: dict, c: dict, s: dict) -> dict:
    """Totals quoted in FINDINGS.md and checked by the tests."""
    totals: dict[str, dict[str, dict[str, int]]] = {}
    purl: dict[str, dict[str, list[int]]] = {}
    for converter in CONVERTERS:
        totals[converter] = {}
        purl[converter] = {}
        for key in f["sources"][0]["routes"][converter]["status"]:
            count: Counter[str] = Counter()
            pair = [0, 0]
            for e in f["sources"]:
                count.update(e["routes"][converter]["status"][key])
                pair = [
                    a + b
                    for a, b in zip(
                        pair, e["routes"][converter]["purl"][key], strict=True
                    )
                ]
            totals[converter][key] = dict(sorted(count.items()))
            purl[converter][key] = pair
    return {
        "field": totals,
        "field_determined_and_same_purl": purl,
        "copies": c["checks"] | {"ways": c["ways"], "groups": len(c["groups"])},
        "shape": {
            e["name"]: {
                r: {
                    k: {
                        x: v[x]
                        for x in (
                            "linked",
                            "determined",
                            "same_purl_by_round",
                            "same_purl",
                            "same_identifier",
                        )
                    }
                    for k, v in e["routes"][r]["views"].items()
                }
                for r in CONVERTERS
            }
            for e in s["sources"]
        },
    }


def run(pilot_root: Path, out: Path) -> dict:
    """Write every evidence file and return the summary."""
    pilot = Pilot(pilot_root)
    f, c, s = field(pilot), copies(pilot), shape(pilot)
    write_json(out / "field.json", f)
    write_json(out / "copies.json", c)
    write_json(out / "shape.json", s)
    total = summary(f, c, s)
    path = out / "summary.json"
    text = json.dumps(total | {"provenance": pilot.provenance()}, indent=2) + "\n"
    # REQ: utf-8 and \n on every platform, so rebuilt files are byte-identical.
    path.write_text(text, encoding="utf-8", newline="\n")
    return total
