"""Regression tests for the quality gates (evidence / framework / challenge)."""
import unittest

from tools.gates import (
    challenge_gate, evidence_gate, framework_gate, run_all_gates, NAMED_FRAMEWORKS,
)
from tools.license_checker import resolve
from tools.scoring_engine import score_dependency
from tools.schema import (
    Advisory, AuditReport, Dependency, Ecosystem, ProjectGrade, RemediationAction,
    RoadmapItem, Severity,
)


def _scored(name="lib", with_advisory=True, with_evidence=True, with_framework=True):
    dep = Dependency(name=name, ecosystem=Ecosystem.NPM, version="1.0.0",
                     is_direct=True, purl="pkg:npm/%s@1.0.0" % name)
    dep.license = resolve("MIT")
    if with_advisory:
        dep.advisories = [Advisory(id="CVE-1", source="NVD", summary="x",
                                   severity=Severity.HIGH, cvss_v3=8.0,
                                   url="https://nvd/CVE-1")]
    if with_evidence:
        dep.evidence = ["parsed from package.json"]
    s = score_dependency(dep, project_license="MIT")
    if not with_framework:
        s.dimensions.framework = "ad-hoc rubric"
    return s


class TestGates(unittest.TestCase):

    def test_evidence_gate_passes(self):
        s = _scored()
        g = evidence_gate([s])
        self.assertTrue(g.passed)

    def test_evidence_gate_fails_when_no_evidence(self):
        s = _scored(with_evidence=False)
        # clear all evidence on the score object too
        s.evidence = []
        g = evidence_gate([s])
        self.assertFalse(g.passed)

    def test_framework_gate_passes(self):
        s = _scored()
        g = framework_gate([s])
        self.assertTrue(g.passed)

    def test_framework_gate_fails_on_ad_hoc(self):
        s = _scored(with_framework=False)
        g = framework_gate([s])
        self.assertFalse(g.passed)

    def test_challenge_gate_flags_accept_on_critical(self):
        s = _scored(name="crit")
        s.dependency.advisories = [Advisory(id="CVE-C", source="NVD", summary="x",
                                            severity=Severity.CRITICAL, cvss_v3=9.9,
                                            url="https://x")]
        # re-score so dimensions reflect the critical advisory
        s = score_dependency(s.dependency, project_license="MIT")
        report = AuditReport(project_name="t", ecosystem=Ecosystem.NPM,
                             dependencies=[s], project_overall=50.0,
                             project_grade=ProjectGrade.F,
                             roadmap=[RoadmapItem(dependency_name="crit",
                                                  action=RemediationAction.ACCEPT,
                                                  rationale="x", from_version="1.0.0",
                                                  to_version=None, effort=1,
                                                  risk_reduction=0)])
        g = challenge_gate(report)
        self.assertFalse(g.passed)

    def test_challenge_gate_flags_upgrade_without_target(self):
        s = _scored(name="up")
        report = AuditReport(project_name="t", ecosystem=Ecosystem.NPM,
                             dependencies=[s], project_overall=80.0,
                             project_grade=ProjectGrade.B,
                             roadmap=[RoadmapItem(dependency_name="up",
                                                  action=RemediationAction.UPGRADE,
                                                  rationale="x", from_version="1.0.0",
                                                  to_version=None, effort=2,
                                                  risk_reduction=20)])
        g = challenge_gate(report)
        self.assertFalse(g.passed)

    def test_run_all_gates_populates_limitations(self):
        s = _scored(with_framework=False)
        report = AuditReport(project_name="t", ecosystem=Ecosystem.NPM,
                             dependencies=[s], project_overall=80.0,
                             project_grade=ProjectGrade.B)
        run_all_gates(report)
        self.assertEqual(len(report.gates), 3)
        self.assertTrue(any("framework" in lim for lim in report.limitations))


if __name__ == "__main__":
    unittest.main()
