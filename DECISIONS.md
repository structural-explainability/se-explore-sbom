# DECISIONS

<!-- markdownlint-disable MD024 -->

Architectural decisions for `se-explore-sbom`.

This document records current load-bearing decisions, rationale, and consequences.

---

## EXS-D-0001: Every page marks what its content rests on

### Date recorded

2026-12-26

### Decision

Each page marks its content as one of three kinds:

- **Registered result**: taken from the pilot's frozen record.
- **Exploratory**: computed here from the same preserved documents,
  after the registered results were known.
- **Hypothetical**: a possibility listed to reason with, not an observation.

### Rationale

The views place all three kinds side by side. Without marks, a reader could
take an exploratory result for a registered one.

### Consequences

- A new view states its kind before it is published.
- `FINDINGS.md` keeps registered results in a section of their own.

---

## EXS-D-0002: The pilot is read, never changed

### Date recorded

2026-12-26

### Decision

`se-explore-sbom analyze` reads the preserved documents and results of
`se-pilot-identity-preservation-supply-chain-software` and writes only to
`data/` in this repository. It stops if its count of single counterparts
by hash differs from the pilot's Freeze 04 reference on any route.

### Rationale

The scientific record belongs to the pilot. A visualization does not change
a definition or a finding.

### Consequences

- `data/` records the pilot commit and the SHA-256 of every document read.
- The pages build and the tests run from `data/` without the pilot.

---

## EXS-D-0003: Names, versions, PURLs and identifiers are never used to match

### Date recorded

2026-12-26

### Decision

Matching uses only the admitted hashes, containment links and dependency
links. PURLs, identifiers and install paths are compared afterward.

### Rationale

A comparison says something only if the matching did not already use it.

### Consequences

- `refine.py` does not read names, versions, PURLs, identifiers or paths.
- Agreement is reported as a cross-check. Paths, nesting and dependencies
  come from one npm installation, so they are not independent evidence.

---

## EXS-D-0004: Matching by structure states its assumption

### Date recorded

2026-12-26

### Decision

A pair is reported when both components stand alone with the same label.
This pairing is forced only if some one-to-one correspondence keeps every
admitted link. The pages and `FINDINGS.md` state that assumption.

### Rationale

If a converter moves or drops links, a unique answer can be wrong.

### Consequences

- `tests/test_refine.py` keeps a constructed case with a wrong unique answer.
- The result is not described as what the converter did. That needs a mapping
  log or a traced run.

---

## EXS-D-0005: Dependency links from the product are a separate choice

### Date recorded

2026-12-26

### Decision

"Known by its connections" offers the dependency links with and without those
from the product itself. The corpus view leaves them out on both sides.

### Rationale

cdx2spdx omits every link from the product to its direct dependencies.
Showing both choices shows how that loss spreads.

### Consequences

- Totals differ by choice: on Syft routes, 1,355 matches with the product's
  links and 1,342 without them. Each total states which it uses.

---

## EXS-D-0006: Standalone HTML, no frontend framework

### Date recorded

2026-12-26

### Decision

Python (standard library only) builds standalone HTML pages with inline CSS,
JavaScript and data. No framework, bundler or server. The project is not
published to PyPI (`Private :: Do Not Upload`).

### Rationale

A page opens from a folder, offline, and keeps working without maintenance
of outside packages.

### Consequences

- A test checks that the pages load nothing from elsewhere and match `data/`.
- `tools/figures.py` needs Pillow and a Chromium browser. It is not part of
  the package or its tests.

<!-- markdownlint-enable MD024 -->
