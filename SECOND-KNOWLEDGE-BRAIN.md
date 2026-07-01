# SECOND-KNOWLEDGE-BRAIN.md -- Open-source Dependency Risk & License Compliance Audit

> Self-improving domain knowledge base for the `opensource-dependency-risk-audit`
> skill. Grown continuously by `tools/knowledge_updater.py`.

## Core Concepts & Frameworks
- **OWASP Dependency-Check & CycloneDX/SPDX SBOM standards** -- SBOM component shape, Package URLs, CPE.
- **CVSS v3.1/v4.0 severity scoring and CVE/GHSA advisory mapping** -- CVE dimension.
- **OpenSSF Scorecard for project maintenance health** -- maintenance dimension (10 checks, 0-10 score).
- **SPDX license identifiers + copyleft/permissive compatibility matrix** -- license dimension.
- **NIST Secure Software Development Framework (SSDF, SP 800-218)** -- process gating context.
- **Semantic-versioning & dependency-freshness (libyear) metrics** -- freshness dimension.

## Key Research Papers & Standards
| Title | Authors / Org | Year | Venue | DOI/Link | Relevance |
|-------|---------------|------|-------|----------|-----------|
| CVSS v3.1 Specification Document | FIRST.org | 2019 | Specification | https://www.first.org/cvss/v3.1/specification-document | CVE severity scoring backbone. |
| CVSS v4.0 Specification Document | FIRST.org | 2023 | Specification | https://www.first.org/cvss/v4.0/specification-document | Next-gen severity scoring. |
| CycloneDX SBOM Specification v1.6 | OWASP | 2024 | Standard | https://cyclonedx.org/specification/ | SBOM component model used by sbom_builder. |
| SPDX Specification v2.3 | Linux Foundation | 2022 | Standard | https://spdx.github.io/spdx-spec/ | License identifiers + compatibility matrix. |
| OpenSSF Scorecard | OpenSSF | 2022 | Tooling/Standard | https://github.com/ossf/scorecard | Maintenance-health scoring (10 checks). |
| Security Scorecards Action | OpenSSF | 2021 | Tooling | https://securityscorecards.dev/ | Automated Scorecard consumption. |
| Backstabber's Knife Collection | Ohm et al. | 2020 | USENIX Security | https://arxiv.org/abs/2005.09535 | Malicious package taxonomy (supply-chain). |
| Towards Measuring Supply Chain Attacks on Package Repositories | Vu et al. | 2020 | arXiv cs.CR | https://arxiv.org/abs/2002.01139 | Dependency confusion / typosquatting. |
| Package Management Security | Vu et al. | 2021 | IEEE S&P | https://doi.org/10.1109/SP40001.2021.00010 | Empirical study of npm/PyPI risks. |
| Counting (Dynamic) Dependencies with libyear | Tidelift | 2019 | Metric | https://libyear.com/ | Freshness/libyear metric. |
| NIST SP 800-218 SSDF | NIST | 2022 | Practice Guide | https://csrc.nist.gov/pubs/sp/800/218/final | Secure development framework gating. |
| OSV.dev: A distributed vulnerability database | Google | 2021 | Tooling | https://osv.dev/ | Open advisory aggregation. |
| GitHub Advisory Database | GitHub | 2020 | Database | https://github.com/advisories | Reviewed GHSA advisories. |

## State-of-the-Art Methods & Tools
- Apply the frameworks above as the scoring backbone; no ad-hoc rubrics.
- Prefer the highest available evidence tier (Systematic Review > Meta-Analysis >
  RCT/benchmark > Cohort/field study > Expert opinion > Blog).
- Triangulate multiple feeds (OSV + GHSA + NVD) before asserting a CVE score.
- Dedupe advisories by id + aliases; prefer the highest CVSS version available.
- Discount CVE penalty when a fixed version is published (upgradability signal).

## Authoritative Data Sources
- OSV.dev and GitHub Advisory Database (GHSA)
- NIST National Vulnerability Database (nvd.nist.gov)
- OpenSSF Scorecard and Best Practices badge
- SPDX license list (spdx.org/licenses)
- ecosystem registries (npm, PyPI, Maven Central, crates.io, Go proxy)

## Analytical Frameworks (Scoring Backbone)
The skill scores every deliverable against the named frameworks above; each
scoring dimension cites the framework it derives from. Baseline weights:
CVE 0.40, maintenance 0.25, license 0.20, freshness 0.15
(`tools.scoring_engine.DIMENSION_WEIGHTS`).

## Self-Update Protocol
- **Tool:** `tools/knowledge_updater.py`
- **ArXiv categories:** cs.SE, cs.CR
- **Search queries:**
  - `software supply chain security SBOM`
  - `open source dependency vulnerability propagation`
  - `license compliance copyleft analysis`
  - `dependency confusion typosquatting`
- **Domains:** osv.dev, nvd.nist.gov, spdx.org, openssf.org
- **Frequency:** weekly cron (graceful no-op when offline).
- **Append format:** date-stamped row in *Key Research Papers* + a *Knowledge
  Update Log* line; deduplicate by URL/DOI SHA-1 hash (stored as `<!--h:xxxxxxxxxxxx-->`).

## Knowledge Update Log
- 2026-06-18 -- Brain initialized with core frameworks and seed sources for `opensource-dependency-risk-audit`.
- 2026-07-01 -- Brain seeded with foundational references (CVSS v3.1/v4.0, CycloneDX, SPDX, OpenSSF Scorecard, libyear, SSDF, OSV, GHSA) and empirical supply-chain papers. Production `knowledge_updater.py` ready for weekly live crawl.
