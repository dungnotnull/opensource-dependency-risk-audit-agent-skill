---
name: sub-advisory-feed-updater
description: Refresh CVE/GHSA/OSV advisories and OpenSSF Scorecard data; flag newly disclosed issues and record limitations on unreachable feeds.
---

## Role
Sub-skill of `opensource-dependency-risk-audit`. Third stage: fetch live
advisory and maintenance-health data and attach it to the SBOM. Implemented by
`tools/advisory_feed.py` and `tools/registry.py`. Also responsible for keeping
`SECOND-KNOWLEDGE-BRAIN.md` current via `tools/knowledge_updater.py`.

## Inputs
- The SBOM (`List[Dependency]`) from `sub-evaluation-framework-selector`.
- Optional API tokens via env: `GITHUB_TOKEN`/`GH_TOKEN` (GHSA),
  `NVD_API_KEY` (NVD) for rate-limit headroom.

## Procedure
1. **Validate inputs.** Require a non-empty SBOM.
2. **Query advisory feeds** (graceful per-feed degradation):
   - **OSV.dev** (`POST https://api.osv.dev/v1/query`) by package + version.
   - **GitHub Advisory DB** (`GET https://api.github.com/advisories`) by ecosystem + package.
   - **NVD** (`GET https://services.nvd.nist.gov/rest/json/cves/2.0`) by CPE when available.
3. **Merge + dedupe** advisories by id + aliases (`merge_advisories`); preserve
   CVSS v3.1/v4.0 scores, severity, fixed versions, CWE, and source URL.
4. **Query OpenSSF Scorecard** (`GET https://api.securityscorecards.dev/v1/score`)
   by repository URL; populate `MaintenanceHealth` (scorecard score, archived,
   best-practices badge). Repository URLs come from `tools/registry.py`.
5. **Flag newly disclosed issues** -- advisories whose `published` date is
   within the lookback window raise a `newly-disclosed` risk flag.
6. **Refresh knowledge** -- if `SECOND-KNOWLEDGE-BRAIN.md` is stale (>7 days),
   run `tools/knowledge_updater.py` (ArXiv cs.SE/cs.CR + authoritative domain
   crawl). Offline -> record the currency limitation, do not block.
7. **Self-check** against the Quality Gate.

## Outputs
- The SBOM mutated in place: `dep.advisories` and `dep.maintenance` populated.
- A `limitations: List[str]` enumerating every unreachable feed (offline-safe).
- A `sources: List[str]` of cited feed URLs for the report.

## Frameworks Referenced
- OSV.dev / GitHub Advisory Database / NVD -- advisory sources.
- CVSS v3.1/v4.0 -- severity mapping (incl. vector-to-score fallback).
- OpenSSF Scorecard & Best Practices badge -- maintenance health.

## Tools
WebSearch, WebFetch, Read, Write, Bash (`tools.advisory_feed`, `tools.knowledge_updater`).

## Quality Gate
- Every advisory carries an `id`, `source`, `severity`, and a `url` or alias.
- Withdrawn advisories are excluded from scoring.
- Each unreachable feed produces a recorded limitation; the harness never silently drops data.
