# -*- coding: utf-8 -*-
"""Audit harness — orchestrates the full sub-skill pipeline.

This is the Python counterpart to ``skills/main.md``. It runs the four
sub-skills in order, refreshes knowledge when stale, runs the quality gates,
and synthesises the final :class:`tools.schema.AuditReport`.

Designed for production: every network-touching step degrades gracefully and
records a limitation. A ``offline=True`` flag reproduces the
graceful-degradation test scenario without any network calls.
"""
from __future__ import annotations

import datetime as _dt
import os
from typing import Dict, List, Optional

from . import advisory_feed, gates, license_checker, registry, sbom_builder
from .roadmap import build_roadmap
from .scoring_engine import aggregate_project, score_dependency
from .schema import (
    Advisory, AuditReport, Dependency, DependencyScore, Ecosystem,
    LicenseFamily, ProjectGrade, Severity,
)

SOURCES = [
    "OSV.dev (https://osv.dev)", "GitHub Advisory Database (https://github.com/advisories)",
    "NIST NVD (https://nvd.nist.gov)", "OpenSSF Scorecard (https://securityscorecards.dev)",
    "SPDX license list (https://spdx.org/licenses)", "npm registry (https://registry.npmjs.org)",
    "PyPI JSON API (https://pypi.org/pypi/<name>/json)",
    "Maven Central (https://search.maven.org)", "crates.io (https://crates.io)",
    "Go module proxy (https://proxy.golang.org)",
]


def _attach_advisories(deps: List[Dependency], online: bool) -> List[str]:
    if not online:
        return ["advisory feeds skipped (offline mode) — CVE scores use declared data only"]
    limitations: List[str] = []
    osv_map, lim = advisory_feed.query_osv(deps)
    limitations.extend(lim)
    ghsa_map, lim = advisory_feed.query_ghsa(deps)
    limitations.extend(lim)
    nvd_map, lim = advisory_feed.query_nvd(deps)
    limitations.extend(lim)
    merged = advisory_feed.merge_advisories(osv_map, ghsa_map, nvd_map)
    for dep in deps:
        advs = merged.get(dep.purl_or_build, [])
        dep.advisories.extend(advs)
        for a in advs:
            dep.evidence.append("%s advisory %s (severity=%s, cvss=%.1f)"
                                % (a.source, a.id, a.severity.value, a.effective_cvss))
    return limitations


def _attach_scorecard(deps: List[Dependency], online: bool) -> List[str]:
    if not online:
        return []
    scorecard_map, lim = advisory_feed.query_scorecard(deps)
    for dep in deps:
        m = scorecard_map.get(dep.purl_or_build)
        if m is not None:
            dep.maintenance = m
            dep.evidence.append("OpenSSF Scorecard score=%.1f/10" % (m.scorecard_score or 0))
    return lim


def _attach_licenses(deps: List[Dependency], project_license: str,
                     declared_licenses: Optional[Dict[str, str]], online: bool) -> None:
    # 1. licenses declared in the manifest (already on dep.license if parser found them)
    # 2. licenses resolved from registries via enrichment
    if declared_licenses:
        for dep in deps:
            declared = declared_licenses.get(dep.purl_or_build)
            if declared and dep.license is None:
                dep.license = license_checker.resolve(declared)
                dep.evidence.append("license resolved from registry: %s" % declared)
    # refresh SPDX index online for completeness
    if online:
        try:
            license_checker.refresh_spdx_index()
        except Exception:
            pass


def run_audit(manifest_path: str,
              project_name: Optional[str] = None,
              project_license: str = "",
              offline: bool = False,
              output_json: Optional[str] = None,
              output_md: Optional[str] = None) -> AuditReport:
    """Run the full audit pipeline.

    Parameters
    ----------
    manifest_path : str
        Path to a manifest file or a directory containing one.
    project_name : optional
        Override the inferred project name.
    project_license : str
        SPDX id or expression of the project's outbound license (for the
        copyleft compatibility matrix). Empty = assume permissive.
    offline : bool
        Skip all network calls (graceful degradation). Records limitations.
    output_json / output_md : optional
        File paths to write the serialised report.
    """
    online = not offline
    # ---- Sub-skill 1: sub-evaluation-framework-selector (intake + SBOM) ----
    if os.path.isdir(manifest_path):
        deps = sbom_builder.build_sbom_from_dir(manifest_path)
        eco = deps[0].ecosystem if deps else Ecosystem.UNKNOWN
        manifest_dir = manifest_path
    else:
        deps = sbom_builder.build_sbom(manifest_path)
        eco = deps[0].ecosystem if deps else Ecosystem.UNKNOWN
        manifest_dir = os.path.dirname(manifest_path)
    if project_name is None:
        project_name = os.path.basename(os.path.abspath(manifest_dir)) or "project"

    limitations: List[str] = []
    # ---- Sub-skill 2/3: enrichment (registry latest + license) ----
    latest_versions: Dict[str, str] = {}
    if online:
        latest_versions, lim = registry.enrich(deps)
        limitations.extend(lim)
    else:
        limitations.append("registry enrichment skipped (offline mode) — "
                           "freshness & license scores degraded")

    _attach_licenses(deps, project_license, None, online)

    # ---- Sub-skill 3: sub-advisory-feed-updater ----
    limitations.extend(_attach_advisories(deps, online))
    limitations.extend(_attach_scorecard(deps, online))

    # ---- Sub-skill 2: sub-scoring-engine ----
    scores: List[DependencyScore] = []
    for dep in deps:
        scores.append(score_dependency(dep, project_license, latest_versions))

    project_overall, grade = aggregate_project(scores)

    # ---- Sub-skill 4: sub-improvement-roadmap ----
    roadmap = build_roadmap(scores, latest_versions)

    # ---- Knowledge refresh placeholder (offline-safe; run knowledge_updater separately) ----
    # The harness notes brain staleness but does not block on it.

    # ---- Synthesise ----
    report = AuditReport(
        project_name=project_name,
        ecosystem=eco,
        dependencies=scores,
        project_overall=project_overall,
        project_grade=grade,
        roadmap=roadmap,
        sources=list(SOURCES),
        limitations=limitations,
    )
    report.executive_summary = _exec_summary(report)
    report.assumptions = _assumptions(project_license, eco, offline, len(deps))

    # ---- Gates ----
    gates.run_all_gates(report)

    # ---- Output ----
    if output_json:
        with open(output_json, "w", encoding="utf-8") as f:
            f.write(report.to_json())
    if output_md:
        with open(output_md, "w", encoding="utf-8") as f:
            f.write(report.to_markdown())
    return report


def _exec_summary(report: AuditReport) -> str:
    crit = sum(1 for s in report.dependencies
               for a in s.dependency.advisories if a.severity is Severity.CRITICAL and not a.withdrawn)
    high = sum(1 for s in report.dependencies
               for a in s.dependency.advisories if a.severity is Severity.HIGH and not a.withdrawn)
    copyleft = sum(1 for s in report.dependencies
                   if s.dependency.license and s.dependency.license.family
                   in (LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT))
    abandoned = sum(1 for s in report.dependencies if s.risk_flags
                    and any("abandon" in f or "archived" in f for f in s.risk_flags))
    parts = ["Audited %d dependencies (%s ecosystem)."
             % (len(report.dependencies), report.ecosystem.value),
             "Overall risk grade: **%s** (%.1f/100)."
             % (report.project_grade.value, report.project_overall)]
    if crit or high:
        parts.append("Found **%d critical** and **%d high** advisories." % (crit, high))
    if copyleft:
        parts.append("%d dependency(ies) carry strong/network copyleft licenses." % copyleft)
    if abandoned:
        parts.append("%d dependency(ies) show abandonment signals." % abandoned)
    parts.append("Roadmap proposes %d prioritized remediation actions." % len(report.roadmap))
    return " ".join(parts)


def _assumptions(project_license: str, eco: Ecosystem, offline: bool, n_deps: int) -> List[str]:
    a = ["Ecosystem detected as %s." % eco.value,
         "%d dependencies parsed from the manifest (direct + transitive)." % n_deps]
    if project_license:
        a.append("Project outbound license assumed: %s." % project_license)
    else:
        a.append("Project outbound license not specified — assumed permissive for the SPDX matrix.")
    if offline:
        a.append("Offline mode: advisory feeds, registry freshness, and Scorecard were skipped; "
                 "scores are based on manifest data only and explicitly degraded.")
    return a


__all__ = ["run_audit", "SOURCES"]
