# CLUSTER-INTEGRATION.md -- software-devops cluster cross-skill wiring

This document standardizes how the `opensource-dependency-risk-audit` sub-skills
and scoring schema are shared with sibling skills in the **software-devops**
cluster (Software, Code & Infra), so no scoring logic is duplicated across
cluster siblings.

## Shared sub-skill references
Sibling skills reuse the following sub-skills **by reference** (they import the
Python module or invoke the skill file) rather than re-implementing them:

| Sub-skill | Reusable by | Contract |
|-----------|-------------|----------|
| `sub-evaluation-framework-selector` | any skill that ingests a manifest/SBOM | `tools.sbom_builder.build_sbom(path) -> List[Dependency]` |
| `sub-scoring-engine` | any skill that needs multi-dimensional risk scoring | `tools.scoring_engine.score_dependency(dep, project_license, latest_versions) -> DependencyScore` |
| `sub-advisory-feed-updater` | any skill that needs fresh CVE/Scorecard data | `tools.advisory_feed.query_osv/ghsa/nvd/scorecard` |
| `sub-improvement-roadmap` | any skill that emits a remediation plan | `tools.roadmap.build_roadmap(scores, latest_versions) -> List[RoadmapItem]` |
| `tools/license_checker` | any skill doing license compliance | `license_checker.resolve(declared) -> LicenseInfo` + compatibility matrix |

## Standardized scoring schema
All cluster siblings that produce a risk score MUST use the same schema
(`tools/schema.py`) so reports are comparable:

- `ScoringDimensions`: `cve_score`, `maintenance_score`, `license_score`,
  `freshness_score`, each 0-100, each citing its framework in `framework`.
- `DependencyScore.overall` (0-100) + `ProjectGrade` (A-F).
- `RoadmapItem` with `effort` (1-5), `risk_reduction` (0-100), `impact_ratio`.
- `GateResult` for evidence / framework / challenge gates.

Sibling skills may add domain-specific dimensions (e.g. a perf-audit skill adds
a `latency_score`) but MUST keep the four baseline dimensions intact and cite
their frameworks. New dimensions are appended, never replacing the baseline.

## No-duplication rule
- Scoring math lives only in `tools/scoring_engine.py`.
- License logic lives only in `tools/license_checker.py`.
- Advisory fetching lives only in `tools/advisory_feed.py`.
- Siblings import these modules; they do not copy the formulas.

## Integration pattern for a sibling skill
```
from tools.sbom_builder import build_sbom
from tools.scoring_engine import score_dependency, aggregate_project
from tools.advisory_feed import query_osv
from tools.roadmap import build_roadmap
from tools.gates import run_all_gates
```
A sibling's `main.md` declares the shared sub-skills in its "Sub-skills
Available" section with a note: "shared with `opensource-dependency-risk-audit`".

## Backward compatibility
The schema is versioned (`tools.__version__`). Additive changes only; breaking
changes require a major version bump and a migration note here.
