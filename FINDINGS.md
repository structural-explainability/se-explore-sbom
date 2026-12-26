# Findings

**Status: exploratory, 2026-12-26.**
Everything below except the section "Registered results shown" was computed
after the registered results were known, on the same corpus.
It is not a confirmation of anything, and it changes no frozen record.

Input: the preserved sources and targets of
`se-pilot-identity-preservation-supply-chain-software`.
The commit and the SHA-256 of every document read are in `data/summary.json`.
Scope: eight CycloneDX sources (4,189 components) and two converters, cdx2spdx and Syft.

## Registered results shown

The hash-only views show the Freeze 04 classifications as recorded.
A separate computation here gives the same number of single counterparts on every route.

| | cdx2spdx, baseline | cdx2spdx, restricted | Syft, baseline | Syft, restricted |
| --- | --: | --: | --: | --: |
| One counterpart | 3,982 | 2,858 | 0 | 0 |
| Several | 189 | 189 | 0 | 0 |
| No match | 0 | 0 | 4,171 | 3,047 |
| No admitted evidence | 18 | 1,142 | 18 | 1,142 |

## 1. Identical copies

Source: Juice Shop 14.1.1, cdx2spdx route.
The 189 ambiguous occurrences form 52 groups. Each group has as many targets as sources.

| Evidence | One-to-one pairings within the groups | Occurrences with one candidate |
| --- | --: | --: |
| Content hash | 4.89 × 10^69 | 0 |
| and the settled parent | 40,320 | 180 |
| and the parent's parent | 1 | 189 |

That containment resolves all 189 was already recorded in the theory research plan.
The counts, and the following checks, are new here:

- **Install path.** cdx2spdx copies each source record's install path into an SPDX annotation.
  It agrees for 189 of 189 narrowed pairs and 926 of 926 hash-authorized pairs.
  The narrowing does not read it.
- **Dependencies in place of containment** select the same target for 189 of 189.
- **Containment as a whole.** The full assignment pairs all 1,115 components one to one,
  uses every target, and carries the 278 source containment links exactly onto the 278
  target links. The research plan (Q5) lists totality and reflection as open.
  They hold here for this route, with the product left out of both sides.

These checks are not independent of one another.
Paths, nesting and dependencies all come from one npm installation.

The PURL question does not need any of this.
All 925 candidate links lead to a record with the same PURL.
So the PURL survived for each copy if some hash match is its counterpart.

## 2. Shape alone

Method: color refinement on dependency links, with no names, versions, hashes, PURLs or identifiers.
If some one-to-one correspondence keeps every link, it must pair two components
that stand alone with the same label.

| Source, Syft route | Components | Authorized by hash | Matched by shape | Same PURL | Same identifier |
| --- | --: | --: | --: | --: | --: |
| Juice Shop 14.1.1 | 1,115 | 0 | 815 | 815 | 815 |
| Keycloak 10.0.2 | 903 | 0 | 404 | 404 | 404 |
| Proton Bridge 1.6.3 | 201 | 0 | 70 | 70 | 70 |
| Proton Bridge 1.8.0 | 201 | 0 | 66 | 66 | 66 |
| Total | 2,420 | 0 | 1,355 | 1,355 | 1,355 |

PURLs and identifiers were compared afterward.
"Same identifier" means the target SPDXID ends with the source bom-ref, punctuation ignored.
The other four sources record no dependency links, so shape says nothing about them.

These totals use the product's own links.
Without them the total is 1,342, the figure in the corpus view.

## 3. What each converter keeps

| Evidence | Source | cdx2spdx | Syft |
| --- | --: | --: | --: |
| Components with a content hash | 4,171 | 4,171 | 0 |
| Containment links between components | 278 | 278 | 0 |
| Dependency links between components | 3,050 | 3,050 | 3,050 |
| Dependency links from the product | 183 | 0 | 183 |
| Install paths (npm) | 1,115 | 1,115 | 0 |
| PURLs | 4,189 | 4,189 | 4,189 |

"Content hash" means the fields the pilot reads (`checksums`).
What is hashed is the component's published package, not an installed copy.
For Juice Shop's `kind-of` 3.2.2 and `ansi-regex` 5.0.1, the recorded SHA-512
equals the value the npm registry publishes for the package archive (checked 2026-12-26).
A containment link means the inner component is installed in the outer component's folder.
All 278 agree with the recorded install paths.

## 4. A small loss spreads

cdx2spdx omits all 183 links from the product to its direct dependencies,
on all three routes whose source has them.
For Juice Shop that is 71 of 1,775 links.
If those links are used as evidence anyway, matches rise to 340 in round 2
and fall to 11 by the last round.
Leaving the product's links out on both sides restores 814.

No false PURL match appeared in any round.
That is an observation about this case, not a guarantee.
`tests/test_refine.py` has a small constructed case where a broken assumption gives a wrong unique answer.

## What these results do not show

- Which target the converter made from which source. That needs a mapping log or a traced run.
- That the structure-keeping assumption is true. Agreement with it is not proof of it.
- Anything about other SBOMs, ecosystems or converters.
- That an unmatched component was lost, or that its PURL changed.

## Questions raised

1. Should shape evidence be registered as a correspondence criterion and tested on held-out SBOMs?
2. Can a loss of evidence be detected from the two documents alone, before it spreads?
3. On Syft routes, what evidence would separate the components that shape leaves together?
