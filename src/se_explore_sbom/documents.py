"""Read the pilot's preserved SBOM documents. Nothing here writes to the pilot.

Each document becomes a list of components, in document order, plus the
relationships recorded between them. Hash labels use the pilot's frozen
normalization (SHA1, SHA256 and SHA512 gain a hyphen; SHA384 does not).
"""

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re

PRODUCT = -1
ALIASES = {"SHA256": "SHA-256", "SHA512": "SHA-512", "SHA1": "SHA-1"}
INSTALL_PATH = "cdx:npm:package:path"
PATH_IN_ANNOTATION = re.compile(r'"cdx:npm:package:path","value":"([^"]*)"')

type Edge = tuple[int, int]


@dataclass
class Component:
    """One component record."""

    ref: str
    name: str
    version: str
    purl: str | None
    hashes: frozenset[tuple[str, str]]
    path: str | None = None


@dataclass
class Document:
    """Components and the relationships among them.

    ``PRODUCT`` stands for the described product, which is not one of the
    source's components. An edge ``(a, b)`` in ``depends`` reads "a depends
    on b"; in ``contains``, "a contains b".
    """

    components: list[Component]
    product: Component
    depends: set[Edge] = field(default_factory=set)
    contains: set[Edge] = field(default_factory=set)
    sha256: str = ""


def _algorithm(label: str) -> str:
    label = label.upper().replace("_", "-")
    return ALIASES.get(label, label)


def _read(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def read_cyclonedx(path: Path) -> Document:
    """Read a CycloneDX source; nested components are containment."""
    doc, digest = _read(path)
    out: list[Component] = []
    contains: set[Edge] = set()

    def record(item: dict) -> Component:
        return Component(
            ref=item.get("bom-ref", ""),
            name="/".join(x for x in (item.get("group"), item.get("name")) if x),
            version=item.get("version", ""),
            purl=item.get("purl"),
            hashes=frozenset(
                (_algorithm(h["alg"]), h["content"].lower())
                for h in item.get("hashes", [])
            ),
            path=next(
                (
                    p["value"]
                    for p in item.get("properties", [])
                    if p.get("name") == INSTALL_PATH
                ),
                None,
            ),
        )

    def walk(items: list[dict], parent: int) -> None:
        for item in items:
            index = len(out)
            out.append(record(item))
            if parent != PRODUCT:
                contains.add((parent, index))
            walk(item.get("components", []), index)

    walk(doc.get("components", []), PRODUCT)
    product = record(doc["metadata"]["component"])
    index_of = {c.ref: i for i, c in enumerate(out)}
    index_of.setdefault(product.ref, PRODUCT)
    depends = {
        (index_of[d["ref"]], index_of[target])
        for d in doc.get("dependencies", [])
        for target in d.get("dependsOn", [])
    }
    return Document(out, product, depends, contains, digest)


def read_spdx(path: Path, product: Component) -> Document:
    """Read an SPDX 2.3 target.

    The package for the described product is set aside, as is any package the
    converter added to stand for the document itself (it has no PURL).
    """
    doc, digest = _read(path)
    records: list[tuple[str, Component]] = []
    for p in doc["packages"]:
        found = [
            PATH_IN_ANNOTATION.search(a["comment"]) for a in p.get("annotations", [])
        ]
        records.append(
            (
                p["SPDXID"],
                Component(
                    ref=p["SPDXID"],
                    name=p["name"],
                    version=p.get("versionInfo", ""),
                    purl=next(
                        (
                            r["referenceLocator"]
                            for r in p.get("externalRefs", [])
                            if r["referenceType"] == "purl"
                            and r["referenceCategory"] == "PACKAGE-MANAGER"
                        ),
                        None,
                    ),
                    hashes=frozenset(
                        (_algorithm(h["algorithm"]), h["checksumValue"].lower())
                        for h in p.get("checksums", [])
                    ),
                    path=next((m[1] for m in found if m), None),
                ),
            )
        )
    product_id = next(
        key
        for key, c in records
        if (c.purl == product.purl if product.purl else c.name == product.name)
    )
    kept = [(k, c) for k, c in records if k != product_id and c.purl]
    index_of = {k: i for i, (k, _) in enumerate(kept)} | {product_id: PRODUCT}
    depends: set[Edge] = set()
    contains: set[Edge] = set()
    for r in doc.get("relationships", []):
        a = index_of.get(r["spdxElementId"])
        b = index_of.get(r["relatedSpdxElement"])
        if a is None or b is None:
            continue
        kind = r["relationshipType"]
        if kind == "DEPENDS_ON":
            depends.add((a, b))
        elif kind == "DEPENDENCY_OF":
            depends.add((b, a))
        elif kind == "CONTAINS" and a != PRODUCT:
            contains.add((a, b))
        elif kind.endswith("COMPONENT_OF"):
            contains.add((b, a))
    return Document(
        [c for _, c in kept],
        next(c for k, c in records if k == product_id),
        depends,
        contains,
        digest,
    )
