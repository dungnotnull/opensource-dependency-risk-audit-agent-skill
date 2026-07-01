# CLAUDE.md -- Open-source Dependency Risk & License Compliance Audit

**Skill slug:** `opensource-dependency-risk-audit`
**Source idea:** #174 (Vietnamese backlog `ideas.md`)
**Cluster:** software-devops -- Software, Code & Infra
**Tagline:** Score dependency health, CVE exposure, and license compliance across a project's SBOM.
**Current phase:** Phase 5 -- Integration & Cross-Skill Wiring (all phases complete).

## Problem This Skill Solves
Projects pull in hundreds of transitive dependencies and silently inherit known
CVEs, abandoned libraries, and incompatible licenses. This skill builds a
software bill of materials, scores each dependency for security, maintenance
health, and license risk against recognized standards, and continuously
refreshes against vulnerability and advisory feeds.

## Harness Flow (Summary)
1. **Intake** -> `sub-evaluation-framework-selector` detects ecosystem, parses manifest, builds SBOM.
2. **Enrich** -> `tools/registry.py` resolves latest versions + declared licenses.
3. **Score / screen** -> `sub-scoring-engine` multi-dimensional scoring + project grade.
4. **Advisory refresh** -> `sub-advisory-feed-updater` queries OSV/GHSA/NVD/Scorecard.
5. **Knowledge refresh** -> optional `tools/knowledge_updater.py` run keeps `SECOND-KNOWLEDGE-BRAIN.md` current.
6. **Gate** -> evidence + framework + challenge quality gates (`tools/gates.py`).
7. **Synthesize** -> `sub-improvement-roadmap` + main harness emits the scored report + roadmap.

## Sub-skills
- `skills/sub-evaluation-framework-selector.md` -- Detect ecosystem, parse manifest, build SBOM, select rubric.
- `skills/sub-scoring-engine.md` -- Score CVE / maintenance / license / freshness; aggregate project grade.
- `skills/sub-advisory-feed-updater.md` -- Refresh CVE/GHSA/OSV + OpenSSF Scorecard; flag new issues.
- `skills/sub-improvement-roadmap.md` -- Prioritized remediation roadmap (effort x impact).

## Production Tooling (Python package in `tools/`)
`sbom_builder`, `registry`, `advisory_feed`, `license_checker`,
`scoring_engine`, `roadmap`, `gates`, `audit_harness`, `report`, `cli`,
`knowledge_updater`, `http`, `schema`. Zero runtime dependencies (stdlib only).
Run: `python -m tools.cli audit path/to/manifest --license MIT --out report.md`.

## Tools Required
WebSearch, WebFetch, Read, Write, Bash

## Knowledge Sources (for crawl + reasoning)
- OSV.dev and GitHub Advisory Database (GHSA)
- NIST National Vulnerability Database (nvd.nist.gov)
- OpenSSF Scorecard and Best Practices badge
- SPDX license list (spdx.org/licenses)
- ecosystem registries (npm, PyPI, Maven Central, crates.io, Go proxy)

## Supporting Python Tools
- `tools/knowledge_updater.py` -- ArXiv (cs.SE, cs.CR) + authoritative domain
  crawl pipeline that scores by recency + relevance, deduplicates by URL/DOI
  hash, and appends to `SECOND-KNOWLEDGE-BRAIN.md`. Recommended: weekly cron.

## Active Development Tasks
- [x] Scaffold all required deliverables
- [x] Define >=3 sub-skills with quality gates
- [x] Ground scoring in named world-renowned frameworks
- [x] Wire knowledge_updater crawl sources
- [x] Implement production-grade Python audit pipeline (`tools/`)
- [x] Seed SECOND-KNOWLEDGE-BRAIN with foundational references
- [x] Add regression fixtures + 63 automated tests for the 6 scenarios
- [x] Cross-skill wiring doc + standardized scoring schema (Phase 5)

## Reference Docs (this folder)
- `PROJECT-detail.md` -- full technical spec
- `PROJECT-DEVELOPMENT-PHASE-TRACKING.md` -- phase roadmap
- `SECOND-KNOWLEDGE-BRAIN.md` -- self-improving knowledge base
- `skills/main.md` -- harness entry point
- `skills/CLUSTER-INTEGRATION.md` -- cross-skill wiring
- `README.md` -- usage + project layout
