# SE Explore: SBOM

[![Docs Site](https://img.shields.io/badge/docs-site-blue?logo=github)](https://structural-explainability.github.io/se-explore-sbom/)
[![Repo](https://img.shields.io/badge/repo-GitHub-black?logo=github)](https://github.com/structural-explainability/se-explore-sbom)
[![Python 3.15](https://img.shields.io/badge/python-3.15%2B-blue?logo=python)](./pyproject.toml)
[![uv managed](https://img.shields.io/badge/uv-managed-DE5FE9?logo=uv)](https://docs.astral.sh/uv/)
[![ty type checked](https://img.shields.io/badge/ty-type_checked-DE5FE9)](https://docs.astral.sh/ty/)
[![Zensical docs](https://img.shields.io/badge/Zensical-docs-blue)](https://zensical.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

[![CI](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/ci-python-zensical.yml/badge.svg?branch=main)](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/ci-python-zensical.yml)
[![Docs-Deploy](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/deploy-zensical.yml/badge.svg?branch=main)](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/deploy-zensical.yml)
[![Release](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/release-on-tag.yml/badge.svg)](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/release-on-tag.yml)
[![Links](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/links.yml/badge.svg?branch=main)](https://github.com/structural-explainability/se-explore-sbom/actions/workflows/links.yml)
[![Dependabot](https://img.shields.io/badge/Dependabot-enabled-brightgreen.svg)](https://github.com/structural-explainability/se-explore-sbom/security)

> Interactive views of the evidence for component correspondence in SBOM conversion.

A converter turns one software bill of materials (SBOM) into another.
Which record became which, and how would you know?

These pages accompany the ChainSEC 2027 poster,
"When Is It Still the Same Component? Evidence for Correspondence in SBOM Conversion."

## Views

| Page                                                | Question                                                               |
| --------------------------------------------------- | ---------------------------------------------------------------------- |
| [Which copy is which?](docs/en/copies.html)         | When records look identical, what tells them apart?                    |
| [Known by its connections](docs/en/shape.html)      | How much can the dependency structure identify with every name hidden? |
| [What the evidence settles](docs/en/field.html)     | How does the admitted evidence change what can be determined?          |
| [Every way it could have gone](docs/en/worlds.html) | Which claims hold whatever happened?                                   |

New to SBOMs? Start with [SBOMs for Engineers](docs/en/engineers.html).

Explore online at
[structural-explainability.github.io/se-explore-sbom](https://structural-explainability.github.io/se-explore-sbom/en/),
or open `docs/en/index.html` in a browser.
The local pages need no installation, server or network connection.

## Status of the content

Each page marks its content:

- **Registered result**: taken from the frozen record of
  `se-pilot-identity-preservation-supply-chain-software`.
- **Exploratory**: computed here from the same preserved documents,
  after the registered results were known.
- **Hypothetical**: a possibility listed to reason with, not an observation.

[FINDINGS.md](./FINDINGS.md) records what was found, the assumptions, and the limits.

## Rebuild

`analyze` reads a local copy of the pilot (`--pilot` gives its folder) and writes only to `data/`.
The other steps do not need the pilot.

```shell
uv sync
uv run se-explore-sbom analyze
uv run se-explore-sbom build
uv run python -m pytest
```

| Part                            | Location                                  |
| ------------------------------- | ----------------------------------------- |
| Reading the preserved documents | `src/se_explore_sbom/documents.py`        |
| Telling components apart        | `src/se_explore_sbom/refine.py`           |
| Evidence files                  | `src/se_explore_sbom/analyze.py`, `data/` |
| Page sources                    | `src/se_explore_sbom/web/`                |
| Print-resolution figures        | `tools/figures.py`, `docs/en/figures/`    |

A view can be linked by its address, for example
`shape.html#c=cdx2spdx&r=2` or `field.html#k=strong01`.

## Changelog

[CHANGELOG.md](./CHANGELOG.md)

## Citation

[CITATION.cff](./CITATION.cff)

## Decisions

[DECISIONS.md](./DECISIONS.md)

## License

[Apache 2.0](./LICENSE)
