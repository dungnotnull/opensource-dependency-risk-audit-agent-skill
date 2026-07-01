# -*- coding: utf-8 -*-
"""Markdown report renderer for :class:`tools.schema.AuditReport`.

Produces the six-section professional deliverable defined in
``skills/main.md`` Output Format.
"""
from __future__ import annotations

from typing import List

from .schema import AuditReport, DependencyScore, RoadmapItem


def _fmt_flags(flags: List[str]) -> str:
    if not flags:
        return "none"
    return "; ".join(flags)


def render_markdown(report: AuditReport) -> str:
    lines: List[str] = []
    lines.append("# Dependency Risk & License Compliance Audit — %s" % report.project_name)
    lines.append("")
    lines.append("*Generated: %s | Ecosystem: %s | Overall: %.1f/100 (Grade %s)*"
                 % (report.generated_at, report.ecosystem.value,
                    report.project_overall, report.project_grade.value))
    lines.append("")
    # 1. Executive summary
    lines.append("## 1. Executive Summary")
    lines.append(report.executive_summary or
                 ("Project overall risk score is **%.1f/100** (grade **%s**). "
                  "See findings and roadmap below."
                  % (report.project_overall, report.project_grade.value)))
    lines.append("")
    # 2. Inputs & assumptions
    lines.append("## 2. Inputs & Assumptions")
    if report.assumptions:
        for a in report.assumptions:
            lines.append("- %s" % a)
    else:
        lines.append("- Manifest parsed; ecosystem detected as %s." % report.ecosystem.value)
    lines.append("")
    # 3. Multi-dimensional score
    lines.append("## 3. Multi-Dimensional Score")
    lines.append("| Dependency | Version | Direct | CVE | Maint. | License | Fresh. | Overall | Grade | Risk flags |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for s in report.dependencies:
        d = s.dependency
        lines.append("| %s | %s | %s | %.0f | %.0f | %.0f | %.0f | %.1f | %s | %s |"
                     % (d.name, d.version, "yes" if d.is_direct else "no",
                        s.dimensions.cve_score, s.dimensions.maintenance_score,
                        s.dimensions.license_score, s.dimensions.freshness_score,
                        s.overall, s.grade.value,
                        _fmt_flags(s.risk_flags)[:160]))
    lines.append("")
    lines.append("*Framework: %s*" %
                 (report.dependencies[0].dimensions.framework if report.dependencies
                  else "CVSS v3.1/v4.0 + OpenSSF Scorecard + SPDX + libyear"))
    lines.append("")
    # 4. Findings
    lines.append("## 4. Findings")
    lines.append("### Strengths")
    strengths = [s for s in report.dependencies if s.overall >= 85]
    if strengths:
        for s in strengths[:10]:
            lines.append("- %s@%s — overall %.1f, no material risk flags."
                         % (s.dependency.name, s.dependency.version, s.overall))
    else:
        lines.append("- No dependency scored >=85.")
    lines.append("")
    lines.append("### Risks")
    risks = sorted([s for s in report.dependencies if s.risk_flags], key=lambda s: s.overall)
    if risks:
        for s in risks[:20]:
            lines.append("- **%s@%s** (%.1f): %s"
                         % (s.dependency.name, s.dependency.version, s.overall,
                            _fmt_flags(s.risk_flags)))
    else:
        lines.append("- No material risk flags raised.")
    lines.append("")
    # 5. Improvement roadmap
    lines.append("## 5. Improvement Roadmap (effort x impact)")
    lines.append("| # | Dependency | Action | From | To | Effort | Risk reduction | Impact ratio |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for i, item in enumerate(report.roadmap, 1):
        lines.append("| %d | %s | %s | %s | %s | %d | %d | %.2f |"
                     % (i, item.dependency_name, item.action.value,
                        item.from_version, item.to_version or "—",
                        item.effort, item.risk_reduction, item.impact_ratio))
    lines.append("")
    # 6. Sources & limitations
    lines.append("## 6. Sources & Limitations")
    if report.sources:
        lines.append("**Sources:**")
        for src in sorted(set(report.sources)):
            lines.append("- %s" % src)
    if report.limitations:
        lines.append("")
        lines.append("**Limitations:**")
        for lim in report.limitations:
            lines.append("- %s" % lim)
    # gate summary
    lines.append("")
    lines.append("**Quality gates:**")
    for g in report.gates:
        lines.append("- %s: %s — %d evidence, %d warnings"
                     % (g.name, "PASS" if g.passed else "FAIL",
                        len(g.evidence), len(g.warnings)))
    lines.append("")
    return "\n".join(lines)


__all__ = ["render_markdown"]
