# PROJECT-detail.md — Open-source Dependency Risk & License Compliance Audit

## Executive Summary
This skill is a full Claude harness that turns score dependency health, CVE exposure, and license compliance across a project's SBOM. It operates research-first: every material judgment is grounded in a named, citable framework and, where possible, a freshly retrieved source. It produces a professional-grade deliverable: a multi-dimensional score against the chosen framework plus a prioritized, effort/impact-ranked improvement roadmap.

## Problem Statement
Projects pull in hundreds of transitive dependencies and silently inherit known CVEs, abandoned libraries, and incompatible licenses. This skill builds a software bill of materials, scores each dependency for security, maintenance health, and license risk against recognized standards, and continuously refreshes against vulnerability and advisory feeds.

## Target Users & Use Cases
Primary users are practitioners and decision-makers in the **Software, Code & Infra** domain. Trigger examples:
1. User pastes a package.json; skill produces an SBOM and flags 3 dependencies with critical CVEs.
2. A GPL library is pulled into a proprietary product; license check flags copyleft contamination.
3. A dependency is unmaintained (no commits 3 years); skill scores it abandoned and proposes a replacement.
4. New CVE is disclosed for a pinned version; advisory-feed updater raises the project's risk grade.
5. Transitive dependency introduces the risk while the direct one is clean; skill traces the chain.
6. User wants a minimal-change remediation plan; roadmap orders upgrades by risk-reduction per effort.

## Harness Architecture
```
/opensource-dependency-risk-audit (main.md harness)
  -> sub-evaluation-framework-selector              [intake / framing]
  -> sub-scoring-engine              [framework selection / risk-scope screen]
  -> knowledge refresh   [SECOND-KNOWLEDGE-BRAIN via knowledge_updater.py]
  -> sub-advisory-feed-updater              [multi-dimensional scoring]
  -> evidence + challenge gate
  -> improvement roadmap [prioritized, effort/impact]
  -> SYNTHESIZE          [final scored deliverable]
```

## Full Sub-Skill Catalog
### sub-evaluation-framework-selector
- **Purpose:** Detect ecosystem (npm/PyPI/Maven/Cargo), parse the manifest, and select the scoring rubric.
- **Inputs:** outputs of the prior stage + user-provided context.
- **Outputs:** structured findings passed to the next stage.
- **Tools:** WebSearch, WebFetch, Read, Write, Bash
- **Quality gate:** output is schema-valid, evidence-linked, and framework-grounded before the harness proceeds.
### sub-scoring-engine
- **Purpose:** Score each dependency for CVE exposure, maintenance health, and license risk; aggregate to a project risk grade.
- **Inputs:** outputs of the prior stage + user-provided context.
- **Outputs:** structured findings passed to the next stage.
- **Tools:** WebSearch, WebFetch, Read, Write, Bash
- **Quality gate:** output is schema-valid, evidence-linked, and framework-grounded before the harness proceeds.
### sub-advisory-feed-updater
- **Purpose:** Refresh CVE/GHSA/OSV advisories and OpenSSF Scorecard data; flag newly disclosed issues.
- **Inputs:** outputs of the prior stage + user-provided context.
- **Outputs:** structured findings passed to the next stage.
- **Tools:** WebSearch, WebFetch, Read, Write, Bash
- **Quality gate:** output is schema-valid, evidence-linked, and framework-grounded before the harness proceeds.
### sub-improvement-roadmap
- **Purpose:** Produce a prioritized remediation roadmap (upgrade/replace/pin) with effort and risk-reduction impact.
- **Inputs:** outputs of the prior stage + user-provided context.
- **Outputs:** structured findings passed to the next stage.
- **Tools:** WebSearch, WebFetch, Read, Write, Bash
- **Quality gate:** output is schema-valid, evidence-linked, and framework-grounded before the harness proceeds.

## Skill File Format Specification
Every skill file uses YAML frontmatter (`name`, `description`) followed by the required sections: Role & Persona, Workflow (Harness Flow), Sub-skills Available, Tools, Output Format, Quality Gates. The main harness invokes sub-skills via the Skill tool in the order shown above.

## E2E Execution Flow
1. Parse the user request; if inputs are insufficient, `sub-evaluation-framework-selector` asks targeted intake questions.
2. `sub-scoring-engine` selects the governing framework(s) and screens scope/risk; branch to a refusal or disclaimer if out of scope.
3. Refresh knowledge if the brain is stale (>7 days) and WebSearch/WebFetch are available; otherwise degrade gracefully to internal knowledge with a stated limitation.
4. `sub-advisory-feed-updater` scores each dimension, citing evidence per claim.
5. Run the evidence/quality gate(s) and a devil's-advocate challenge pass.
6. Emit the scored report + roadmap in the Output Format below.

## SECOND-KNOWLEDGE-BRAIN Integration
- **Sources:** OSV.dev and GitHub Advisory Database (GHSA); NIST National Vulnerability Database (nvd.nist.gov); OpenSSF Scorecard and Best Practices badge; SPDX license list (spdx.org/licenses); ecosystem registries (npm, PyPI, Maven Central, crates.io)
- **Crawl config:** see `tools/knowledge_updater.py` (ArXiv categories cs.SE, cs.CR; domain queries seeded from the idea).
- **Append format:** date-stamped entries with Title, Authors, Year, Venue, DOI/URL, key finding, relevance note; deduplicated by URL/DOI hash.

## Supporting Tools Spec — knowledge_updater.py
- **Inputs:** search queries + source list (in-file config), optional `--since` date.
- **Outputs:** appended entries in `SECOND-KNOWLEDGE-BRAIN.md` + a run log.
- **Schedule:** weekly cron (graceful no-op when offline).

## Quality Gates
- **Evidence gate:** every material claim is traceable to a cited source or a prior step; prefer the highest evidence tier available.
- **Framework gate:** all scoring is grounded in the named frameworks below — never ad-hoc criteria.
- **Challenge gate:** a devil's-advocate pass has stress-tested the recommendation before it is shown.

## Test Scenarios
See `tests/test-scenarios.md` (>=5 concrete scenarios with expected harness behavior).

## Key Design Decisions
1. Framework-grounded scoring only — no ad-hoc rubrics.
2. Research-first with graceful degradation when offline.
3. Composable sub-skills (>=3) so cluster siblings can reuse them.
4. Deliverable is an artifact (scored report + roadmap), not a chat reply.
5. Evidence/quality gate enforced before any sensitive/regulated output.
