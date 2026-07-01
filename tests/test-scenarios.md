# tests/test-scenarios.md -- Open-source Dependency Risk & License Compliance Audit

Scenario-based regression tests for the `opensource-dependency-risk-audit`
harness. Each scenario asserts the harness flow, framework-grounded scoring,
gate enforcement, and deliverable shape. The corresponding automated tests
live in `tests/test_audit_harness.py` (and unit tests in `test_sbom_builder.py`,
`test_license_checker.py`, `test_scoring_engine.py`, `test_roadmap.py`,
`test_gates.py`). Regression fixtures live in `tests/fixtures/`.

Run: `python -m pytest tests -q` (63 tests) or `python -m unittest discover -s tests`.

## Scenarios

### Scenario 1 -- SBOM + critical CVEs
- **Given:** User pastes a `package.json`; skill produces an SBOM and flags 3 dependencies with critical CVEs.
- **Expected:** intake confirms inputs -> ecosystem detected -> SBOM built -> advisories scored against CVSS v3.1/v4.0 -> evidence + challenge gate passed -> scored report + prioritized roadmap emitted with citations.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario1_critical_cves` (offline; asserts six Output-Format sections, framework grounding, and offline-degradation limitation).
- **Pass criteria:** all quality gates pass; every score cites its framework; roadmap items are effort/impact-ranked. **STATUS: PASS.**

### Scenario 2 -- Copyleft contamination
- **Given:** A GPL library is pulled into a proprietary product; license check flags copyleft contamination.
- **Expected:** SPDX compatibility matrix flags `GPL-3.0-only` as incompatible with the proprietary outbound license; roadmap proposes `replace`.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario2_copyleft_contamination`.
- **Pass criteria:** license risk flag raised; roadmap action = replace. **STATUS: PASS.**

### Scenario 3 -- Abandoned dependency
- **Given:** A dependency is unmaintained (no commits 3 years); skill scores it abandoned and proposes a replacement.
- **Expected:** OpenSSF Scorecard Maintained < 3 + archived + last_commit_days>365 -> abandonment flags; roadmap proposes `replace`.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario3_abandoned_dependency`.
- **Pass criteria:** abandonment flag raised; roadmap action = replace. **STATUS: PASS.**

### Scenario 4 -- Newly disclosed CVE raises grade
- **Given:** New CVE is disclosed for a pinned version; advisory-feed updater raises the project's risk grade.
- **Expected:** adding a Critical advisory to a clean dependency drops its overall score and worsens its project grade.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario4_new_cve_raises_grade`.
- **Pass criteria:** after.overall < before.overall; after.grade index >= before.grade index in A,B,C,D,F. **STATUS: PASS.**

### Scenario 5 -- Transitive dependency chain
- **Given:** Transitive dependency introduces the risk while the direct one is clean; skill traces the chain.
- **Expected:** the transitive dependency carries `is_direct=False` and a `dependency_chain`; its advisories are scored and a remediation action is proposed.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario5_transitive_chain_traced`.
- **Pass criteria:** chain recorded; transitive flagged; roadmap action = upgrade. **STATUS: PASS.**

### Scenario 6 -- Minimal-change remediation plan
- **Given:** User wants a minimal-change remediation plan; roadmap orders upgrades by risk-reduction per effort.
- **Expected:** roadmap sorted by `impact_ratio` desc so the highest-leverage, lowest-effort fix is first.
- **Automated test:** `test_audit_harness.TestAuditHarnessScenarios.test_scenario6_minimal_change_roadmap`.
- **Pass criteria:** `items[0].impact_ratio >= items[1].impact_ratio`. **STATUS: PASS.**

## Cross-cutting checks
- **Graceful degradation:** with all feeds offline, the harness still produces a
  complete six-section deliverable and explicitly states the
  knowledge-currency limitation (`test_offline_graceful_degradation`).
- **Refusal / scope:** unsupported manifests raise `ValueError` with a clear
  message (`test_sbom_builder.TestSbomBuilder.test_unsupported_manifest_raises`).
- **Determinism of structure:** every run yields the six Output-Format sections
  (`test_scenario1_critical_cves` asserts all sections present).
- **JSON round-trip:** `test_json_serialisation_roundtrip` validates the JSON
  artifact shape (ecosystem, dependencies, roadmap, 3 gates).
- **CLI integration:** `test_cli_writes_files` exercises `python -m tools.cli`.

## Expected vs Actual summary
| Scenario | Expected behavior | Automated test | Result |
|----------|-------------------|----------------|--------|
| 1 | SBOM + critical CVE scoring + gates | test_scenario1_critical_cves | PASS |
| 2 | GPL copyleft contamination -> replace | test_scenario2_copyleft_contamination | PASS |
| 3 | Abandoned dep -> replace | test_scenario3_abandoned_dependency | PASS |
| 4 | New CVE lowers grade | test_scenario4_new_cve_raises_grade | PASS |
| 5 | Transitive chain traced | test_scenario5_transitive_chain_traced | PASS |
| 6 | Minimal-change roadmap ordering | test_scenario6_minimal_change_roadmap | PASS |
| CC-1 | Offline graceful degradation | test_offline_graceful_degradation | PASS |
| CC-2 | Refusal on unsupported manifest | test_unsupported_manifest_raises | PASS |
| CC-3 | Six-section structure determinism | test_scenario1_critical_cves | PASS |
| CC-4 | JSON artifact round-trip | test_json_serialisation_roundtrip | PASS |
| CC-5 | CLI writes report files | test_cli_writes_files | PASS |

All 63 tests pass (`python -m pytest tests -q` -> `63 passed`).
