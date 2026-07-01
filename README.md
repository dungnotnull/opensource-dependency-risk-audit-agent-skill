# opensource-dependency-risk-audit

Score dependency health, CVE exposure, and license compliance across a project's
software bill of materials (SBOM) -- grounded in named world-renowned frameworks
(CVSS v3.1/v4.0, OpenSSF Scorecard, SPDX, libyear, NIST SSDF, CycloneDX/SPDX).

This is a Claude skill (see `skills/main.md`) backed by a production-grade,
zero-runtime-dependency Python package in `tools/`.

## What it does
1. Detects the ecosystem (npm / PyPI / Maven / Cargo / Go) and parses the
   manifest into a CycloneDX-style SBOM.
2. Enriches each dependency with the latest published version + declared license
   from the ecosystem registries.
3. Queries OSV.dev, the GitHub Advisory Database, NVD, and OpenSSF Scorecard for
   live CVE/maintenance data.
4. Scores each dependency on four framework-grounded dimensions (CVE exposure,
   maintenance health, license risk, freshness) and aggregates a project grade
   (A-F).
5. Runs evidence / framework / challenge quality gates.
6. Emits a six-section scored report plus a prioritized, effort x impact
   remediation roadmap.

## Install
No third-party runtime dependencies -- stdlib only.

```bash
pip install -e .          # optional; exposes the `dependency-audit` console script
```

Optional (for richer knowledge crawling): `pip install crawl4ai`.
Optional API tokens (rate-limit headroom): `GITHUB_TOKEN`, `NVD_API_KEY`.

## Usage
```bash
# Audit a manifest (online)
python -m tools.cli audit path/to/package.json --license MIT --out report.md --json report.json

# Deterministic offline run (no network; graceful degradation)
python -m tools.cli audit ./my-project --offline --out report.md

# Refresh the self-improving knowledge brain (weekly cron)
python -m tools.cli knowledge --since 2026-01-01
```

Programmatic:
```python
from tools.audit_harness import run_audit
report = run_audit("path/to/package.json", project_license="MIT", offline=True)
print(report.to_markdown())
print(report.project_grade.value)  # "B"
```

## Supported manifests
`package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`,
`Pipfile`, `pom.xml`, `Cargo.toml`, `go.mod` (or a directory containing one).

## Project layout
```
skills/                      Claude skill definitions (harness + 4 sub-skills)
  main.md                    harness entry point
  sub-evaluation-framework-selector.md
  sub-scoring-engine.md
  sub-advisory-feed-updater.md
  sub-improvement-roadmap.md
  CLUSTER-INTEGRATION.md     cross-skill wiring for the software-devops cluster
tools/                       production Python package
  schema.py, sbom_builder.py, registry.py, advisory_feed.py,
  license_checker.py, scoring_engine.py, roadmap.py, gates.py,
  audit_harness.py, report.py, cli.py, knowledge_updater.py, http.py
tests/                       63 regression tests + fixtures
  test-scenarios.md          6 scenarios with expected-vs-actual results
  fixtures/                  package.json, requirements.txt, Cargo.toml, pom.xml, go.mod
SECOND-KNOWLEDGE-BRAIN.md    self-improving domain knowledge base
```

## Testing
```bash
python -m pytest tests -q          # 63 passed
python -m unittest discover -s tests
```

## Frameworks grounded
CVSS v3.1/v4.0 + CVE/GHSA/OSV mapping (CVE dimension) - OpenSSF Scorecard &
Best Practices (maintenance) - SPDX copyleft/permissive matrix (license) -
libyear + semantic versioning (freshness) - NIST SSDF / SP 800-218 (process) -
CycloneDX / SPDX (SBOM shape).

## License
MIT (see `LICENSE`).
