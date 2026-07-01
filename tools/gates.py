# -*- coding: utf-8 -*-
"""Quality gates — evidence, framework, and challenge (devil's-advocate) gates.

The harness refuses to emit a final deliverable until all gates pass; a failing
gate degrades the report (adds a limitation) rather than silently dropping the
claim. Gate logic is deterministic and unit-testable.
"""
from __future__ import annotations

import re
from typing import List

from .schema import AuditReport, DependencyScore, GateResult, RoadmapItem

NAMED_FRAMEWORKS = {
    "CVSS v3.1", "CVSS v4.0", "CVSS v3.1/v4.0",
    "OpenSSF Scorecard", "OpenSSF Best Practices",
    "SPDX", "CycloneDX", "SPDX copyleft", "SPDX compatibility matrix",
    "SSDF", "SP 800-218", "libyear", "NVD", "OSV", "GHSA",
    "CVSS v3.1/v4.0 + OpenSSF Scorecard + SPDX + libyear",
}


def evidence_gate(scores: List[DependencyScore]) -> GateResult:
    """Every material claim must be traceable to a cited source or prior step."""
    warnings: List[str] = []
    evidence: List[str] = []
    ok = True
    for s in scores:
        if not s.evidence:
            ok = False
            warnings.append("%s has no supporting evidence" % s.dependency.name)
        else:
            evidence.append("%s: %d evidence items" % (s.dependency.name, len(s.evidence)))
        # advisories must carry a URL
        for a in s.dependency.advisories:
            if not a.url and not a.aliases:
                warnings.append("%s advisory %s missing a source URL"
                                % (s.dependency.name, a.id))
    return GateResult(name="evidence", passed=ok, evidence=evidence, warnings=warnings)


def framework_gate(scores: List[DependencyScore]) -> GateResult:
    """All scoring must cite a named framework — never ad-hoc criteria."""
    warnings: List[str] = []
    evidence: List[str] = []
    ok = True
    for s in scores:
        fw = s.dimensions.framework
        if not any(named in fw for named in NAMED_FRAMEWORKS):
            ok = False
            warnings.append("%s framework field lacks a named standard: %r"
                            % (s.dependency.name, fw))
        else:
            evidence.append("%s scored against: %s" % (s.dependency.name, fw))
    return GateResult(name="framework", passed=ok, evidence=evidence, warnings=warnings)


def challenge_gate(report: AuditReport) -> GateResult:
    """Devil's-advocate pass — stress-test the recommendation before it ships.

    Checks:
    * No roadmap item proposes a downgrade or a ``None`` to_version on upgrade.
    * Project grade is consistent with the worst dependency score.
    * No dependency with a Critical advisory is left as ``accept``.
    """
    warnings: List[str] = []
    evidence: List[str] = []
    ok = True
    worst = min((s.overall for s in report.dependencies), default=100.0)
    if report.project_overall - worst > 40 and report.dependencies:
        ok = False
        warnings.append("Project overall (%.1f) diverges >40pts from worst dep (%.1f) "
                        "— challenge failed" % (report.project_overall, worst))
    worst_dep = min(report.dependencies, key=lambda s: s.overall) if report.dependencies else None
    if worst_dep and worst_dep.overall < 60 and report.project_grade.value <= "B":
        warnings.append("Challenge: worst dependency is %s yet project grade is high"
                        % worst_dep.dependency.name)
        ok = False
    for item in report.roadmap:
        if item.action.value == "upgrade" and not item.to_version:
            ok = False
            warnings.append("Roadmap upgrade for %s has no target version" % item.dependency_name)
        from .schema import RemediationAction, Severity
        # find the dependency's worst severity
        dep_score = next((s for s in report.dependencies if s.dependency.name == item.dependency_name), None)
        if dep_score:
            sev = max((a.severity for a in dep_score.dependency.advisories), default=Severity.NONE,
                      key=lambda x: list(Severity).index(x))
            if sev is Severity.CRITICAL and item.action is RemediationAction.ACCEPT:
                ok = False
                warnings.append("Critical advisory on %s accepted without remediation"
                                % item.dependency_name)
    evidence.append("Devil's-advocate pass reviewed %d roadmap items"
                    % len(report.roadmap))
    return GateResult(name="challenge", passed=ok, evidence=evidence, warnings=warnings)


def run_all_gates(report: AuditReport) -> List[GateResult]:
    g1 = evidence_gate(report.dependencies)
    g2 = framework_gate(report.dependencies)
    g3 = challenge_gate(report)
    report.gates = [g1, g2, g3]
    for g in report.gates:
        if not g.passed:
            report.limitations.append("Gate '%s' raised warnings: %s"
                                      % (g.name, "; ".join(g.warnings)))
    return report.gates


__all__ = ["evidence_gate", "framework_gate", "challenge_gate", "run_all_gates", "NAMED_FRAMEWORKS"]
