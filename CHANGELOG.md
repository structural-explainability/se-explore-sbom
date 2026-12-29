# Changelog

<!-- markdownlint-disable MD024 -->

All notable changes to this project will be documented in this file.

The format is based on **[Keep a Changelog](https://keepachangelog.com/en/1.1.0/)**
and this project adheres to **[Semantic Versioning](https://semver.org/spec/v2.0.0.html)**.

---

## [Unreleased]

### Added

- A footer on every page: this repository on GitHub, Structural Explainability,
  and ChainSEC 2027.

### Changed

- Updated the shared project files with `pup-up`.
- Docs deployment uses no caches, so that old files are never published.

---

## [0.2.1] - 2026-12-26

### Changed

- "SBOMs for Engineers" says when a list of PURLs is enough, and when a question
  about one of several identical copies needs more.
- The overview opens by saying what a component is, and says "SBOM converter".
- Unclear pronouns in the overview and introduction replaced with the nouns meant.

### Planned

- Follow one note through a conversion: mark one of several identical copies as
  "not affected", convert with current tools, and see which copy has the note
  afterward. Exploratory.
- Compare matching by name and version with matching by hash, for the same eight
  SBOMs. Exploratory.
- Simplify the functions that `radon` rates D or worse.

---

## [0.2.0] - 2026-12-26

### Added

- "SBOMs for Engineers" (`engineers.html`): an introduction that defines each
  term before using it, linked first from the overview and the menu.
- A strip on each view that names the program, the formats, the converter, the
  evidence used, and how to read the picture.
- Definitions on hover, focus or tap for the terms that carry a dotted underline.

### Changed

- Each view names the converter and uses one word for one thing: component
  record, counterpart, dependency link.
- Each view says what is hashed (the published package) and what contains what
  (the folder a component is installed in).
- Print-resolution figures and thumbnails recaptured. Each figure includes its strip.
- `tools/figures.py` captures a card by name instead of by page position.
- `FINDINGS.md` states what the content hash covers and what a containment link means.

---

## [0.1.0] - 2026-12-26

### Added

- Four interactive views in `docs/en`, with an overview page:
  - "Which copy is which?" (`copies.html`): 52 groups of identical packages,
    and how a parent, then the parent's parent, tells the copies apart.
  - "Known by its connections" (`shape.html`): what the dependency structure
    identifies, round by round, with names, hashes and identifiers hidden.
  - "What the evidence settles" (`field.html`): 4,189 components under two
    converters, for each choice of admitted evidence.
  - "Every way it could have gone" (`worlds.html`): 86 possibilities for three
    identical copies, and the claims that hold in all that remain.
- Marks on every page for registered, exploratory and hypothetical content.
- `se-explore-sbom analyze`: reads the preserved SBOMs of
  `se-pilot-identity-preservation-supply-chain-software` and writes `data/`,
  with the pilot commit and the SHA-256 of every document read.
- `se-explore-sbom build`: writes the standalone pages from `data/`.
- Print-resolution figures (`docs/en/figures/`) and the script that captures
  them (`tools/figures.py`).
- README badges for tools and workflow status.
- `SE_MANIFEST.toml` and Markdown lint settings (`.markdownlint-cli2.yaml`).
- `FINDINGS.md`: results, assumptions, limits and open questions.
- Tests that the hash-only view matches the Freeze 04 counts, that the pages
  are current and self-contained, and that a broken assumption can give a
  wrong unique answer.

---

## Notes on Versioning and Releases

- We use **SemVer**:
  - **MAJOR** - breaking changes
  - **MINOR** - backward-compatible changes
  - **PATCH** - fixes, documentation, tooling
- Versions are driven by git tags.
- Tag `vX.Y.Z` to release.

## Release Procedure (Required)

Follow these steps exactly when creating a new release.

### One-Time GitHub Repo Creation (SHA-256)

Init GitHub repo using SHA-256 (rather than default SHA-1)
and verify:

```pwsh
git init --object-format=sha256 --initial-branch=main

git rev-parse --show-object-format
```

### Task 1. Update release metadata (manual edits)

1.1. `CHANGELOG.md`: add section, move unreleased entries, update links
1.2. `CITATION.cff`: update version and date-released
1.3. `pyproject.toml`: update [tool.hatch] `version.fallback-version`

### Task 2. Set up and Validate

Recommended on Windows. Keep tools updated and check Markdown (requires extra tooling).

```shell
git update-git-for-windows
uv self update
uvx pup-clean@latest
uvx pup-clean@latest --delete
npx markdownlint-cli2 --fix

# check complexity; no output is good C or below is good
uvx radon cc src -s -a -n C
uvx radon cc src -s -a
uvx radon mi src -s
```

Required. Update GitHub Actions and
pin all action references to specific vx.y.z SHAs.
Then audit the resulting GitHub configuration
for security findings.
Informational/ignored and some suppressed are fine.

```shell
uvx gha-tools@latest autoupdate --pin=all -s specific --write .github/workflows
uvx zizmor@latest .github/
```

Validate the citation, Python project configuration,
and Structural Explainability manifest.

```shell
uvx cffconvert --validate
uvx --with packaging validate-pyproject pyproject.toml
uvx se-manifest-schema validate-manifest --strict
```

Check the local command-line interface, recompute the evidence files
(requires a local copy of the pilot), and build the interactive pages.

Get situated for release is always last.
If Mac/linux, use `bash sit.sh`.

Build and validate distributions.

```shell
uv run se-explore-sbom --help
uv run se-explore-sbom analyze
uv run se-explore-sbom build

./sit.ps1

uv build
uvx twine check dist/*
```

Proceed when the script completes successfully.

### Task 3. Commit, push, and tag

```shell
git add -A
git commit -m "Prepare X.Y.Z"
git push -u origin main
```

Verify actions run on GitHub. After success:

```shell
git tag vX.Y.Z -m "X.Y.Z"
git push origin vX.Y.Z
```

### Task 4. After tagging, verify tag consistency

```shell
uvx se-manifest-schema check-version --require-tag
```

Confirms CITATION.cff version matches the pushed git tag.
Run this after `git push origin vX.Y.Z`; it will fail before that point.

## Only As Needed (delete a tag)

```shell
git tag -d vX.Y.Z
git push origin :refs/tags/vX.Y.Z
```

## Links

[Unreleased]: https://github.com/structural-explainability/se-explore-sbom/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/structural-explainability/se-explore-sbom/releases/tag/v0.2.1
[0.2.0]: https://github.com/structural-explainability/se-explore-sbom/releases/tag/v0.2.0
[0.1.0]: https://github.com/structural-explainability/se-explore-sbom/releases/tag/v0.1.0

<!-- markdownlint-enable MD024 -->
