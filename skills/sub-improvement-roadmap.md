---
name: sub-improvement-roadmap
description: Produce a prioritized remediation roadmap (upgrade/replace/pin/accept/add-exception) ranked by risk-reduction per effort.
---

## Role
Sub-skill of `opensource-dependency-risk-audit`. Fourth stage: turn the scored
SBOM into a prioritized, minimal-change remediation roadmap. Implemented by
`tools/roadmap.py`.

## Inputs
- `List[DependencyScore]` from `sub-scoring-engine`.
- `latest_versions: Dict[purl, version]` from `tools/registry.py` (for upgrade targets).

## Procedure
1. **Validate inputs.** Require scored dependencies; if empty, return an empty roadmap.
2. **Select a remediation action per at-risk dependency** (priority order):
   1. Critical/High CVE with a published fix -> **upgrade** (target = latest or first fix).
   2. Critical CVE with no fix, or abandoned dep -> **replace**.
   3. Strong/network copyleft incompatibility -> **replace**.
   4. Proprietary/restricted license -> **replace**.
   5. Weak copyleft (LGPL/MPL) -> **add-exception** (documented isolation).
   6. Stale but healthy dep (libyears > 1.5) -> **upgrade**.
   7. Medium CVE with fix -> **upgrade** (lower priority).
   8. Unpinned version + advisories -> **pin** to a safe version.
   9. Low/no-fix residual risk -> **accept** (document the residual).
3. **Estimate effort** (1-5): scales with major-version delta for upgrades;
   replace adds +2; accept is 1.
4. **Estimate risk-reduction** (points recovered on the overall score) per action.
5. **Compute impact_ratio** = risk_reduction / effort.
6. **Rank** by impact_ratio desc, then risk_reduction desc -- so the
   minimal-change, highest-leverage fix is first (Scenario 6).
7. **Self-check** against the Quality Gate.

## Outputs
`List[RoadmapItem]` with `dependency_name`, `action`, `from_version`,
`to_version`, `effort`, `risk_reduction`, `impact_ratio`, `rationale`,
`evidence`.

## Frameworks Referenced
- CVSS v3.1/v4.0 -- severity drives upgrade/replace priority.
- SPDX copyleft matrix -- drives replace/add-exception.
- OpenSSF Scorecard -- abandonment drives replace.
- libyear -- staleness drives upgrade.

## Tools
Read, Write, Bash (`tools.roadmap`).

## Quality Gate
- No `upgrade` item with a `None` target version (enforced by the challenge gate).
- No Critical advisory resolved with `accept` (enforced by the challenge gate).
- Every item cites its rationale and at least one evidence string.
- Roadmap is sorted by impact_ratio (minimal-change ordering).
