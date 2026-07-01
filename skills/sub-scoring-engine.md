---
name: sub-scoring-engine
description: Score each dependency for CVE exposure, maintenance health, license risk, and freshness; aggregate to a project risk grade against named frameworks.
---

## Role
Sub-skill of `opensource-dependency-risk-audit`. Second stage: multi-dimensional
scoring + project-grade aggregation. Implemented by
`tools/scoring_engine.py`, `tools/license_checker.py`, and `tools/registry.py`.

## Inputs
- The SBOM (`List[Dependency]`) from `sub-evaluation-framework-selector`.
- Enrichment: latest versions + declared licenses from `tools/registry.py`.
- Advisories + Scorecard from `sub-advisory-feed-updater`.
- `project_license` (SPDX id) for the compatibility matrix.

## Procedure
1. **Validate inputs.** Require a non-empty SBOM; if enrichment/advisories are
   missing, record a limitation and degrade (do not block).
2. **Score four dimensions per dependency** (each 0-100, higher = healthier):

   | Dimension | Framework | Source |
   |-----------|-----------|--------|
   | CVE exposure | CVSS v3.1/v4.0 | NVD / OSV / GHSA advisories |
   | Maintenance health | OpenSSF Scorecard + Best Practices | Scorecard API + repo signals |
   | License risk | SPDX copyleft/permissive matrix | `license_checker` |
   | Dependency freshness | SemVer + libyear | registry latest version |

   CVE penalty is severity-weighted (Critical/High/Medium/Low) and discounted
   when a fixed version is published. Maintenance blends OpenSSF Scorecard
   (0-10 -> 0-100) with abandonment signals (archived, no commits > 1y, stale
   release cadence). License subtracts points by family (strong/network/weak
   copyleft, proprietary) and flags incompatibility with the project license.
   Freshness estimates libyears behind latest and decays the score.

3. **Aggregate** with weights `DIMENSION_WEIGHTS` (CVE 0.40, maintenance 0.25,
   license 0.20, freshness 0.15). Direct deps weigh 1.0, transitive 0.6.
4. **Project grade** from the weighted overall: A >= 90, B >= 80, C >= 70,
   D >= 60, F < 60.
5. **Self-check** against the Quality Gate.

## Outputs
`List[DependencyScore]` + `(project_overall, ProjectGrade)`. Each
`DependencyScore` exposes `dimensions`, `overall`, `grade`, `risk_flags`,
and `evidence`.

## Frameworks Referenced
- CVSS v3.1/v4.0 severity scoring (CVE/GHSA/OSV mapping).
- OpenSSF Scorecard & Best Practices badge.
- SPDX license identifiers + copyleft/permissive compatibility matrix.
- Semantic versioning + libyear freshness metric.

## Tools
Read, Write, Bash (`tools.scoring_engine`, `tools.license_checker`, `tools.registry`).

## Quality Gate
- Every dimension cites its framework in `ScoringDimensions.framework`.
- No score is computed from ad-hoc criteria.
- Degraded dimensions (offline) are flagged in `risk_flags` and recorded as limitations.
