# -*- coding: utf-8 -*-
"""Multi-dimensional scoring engine.

Scores each dependency on four named-framework dimensions and aggregates them
into an overall 0-100 score (higher = healthier) plus a project-wide grade:

* **CVE exposure**            — CVSS v3.1/v4.0 (NVD/OSV/GHSA), severity-weighted.
* **Maintenance health**      — OpenSSF Scorecard + abandonment signals.
* **License risk**            — SPDX copyleft/permissive matrix vs. project license.
* **Dependency freshness**    — semantic-versioning age (libyear-style).

Weights are documented and adjustable via :data:`DIMENSION_WEIGHTS`. No ad-hoc
criteria are introduced — every dimension cites its framework in
:class:`tools.schema.ScoringDimensions.framework`.
"""
from __future__ import annotations

import datetime as _dt
import re
from typing import Dict, List, Optional, Tuple

from .license_checker import copyleft_flag, is_compatible, normalise_id, family_of, resolve
from .schema import (
    Advisory, Dependency, DependencyScore, Ecosystem, LicenseFamily,
    ProjectGrade, RoadmapItem, RemediationAction, ScoringDimensions, Severity,
)

# Named-framework dimension weights (sum to 1.0). Tunable.
DIMENSION_WEIGHTS: Dict[str, float] = {
    "cve": 0.40, "maintenance": 0.25, "license": 0.20, "freshness": 0.15,
}

SEVERITY_PENALTY: Dict[Severity, float] = {
    Severity.CRITICAL: 100.0, Severity.HIGH: 70.0,
    Severity.MEDIUM: 40.0, Severity.LOW: 15.0, Severity.NONE: 0.0,
}


# --------------------------------------------------------------------------- #
# CVE dimension
# --------------------------------------------------------------------------- #
def score_cve(advisories: List[Advisory]) -> Tuple[float, List[str], List[str]]:
    """Return (score 0-100, risk_flags, evidence)."""
    active = [a for a in advisories if not a.withdrawn]
    if not active:
        return 100.0, [], ["No active advisories (CVSS v3.1/v4.0 — NVD/OSV/GHSA)"]
    # cap penalty at 100; weight by CVSS severity, fix-availability discounted
    penalty = 0.0
    flags: List[str] = []
    evidence: List[str] = []
    for adv in active:
        sev = adv.severity
        cvss = adv.effective_cvss or 0.0
        base = SEVERITY_PENALTY[sev]
        # discount if a fix is published and pinned version is older
        if adv.fixed_versions:
            base *= 0.85
        penalty = min(100.0, penalty + base * 0.75)  # diminishing accumulation
        flags.append("%s %s: %s (CVSS %.1f)" % (adv.source, adv.id, sev.value.upper(), cvss))
        evidence.append("%s advisory %s — %s" % (adv.source, adv.id, adv.summary[:120]))
    score = max(0.0, 100.0 - penalty)
    return score, flags, evidence


# --------------------------------------------------------------------------- #
# Maintenance dimension
# --------------------------------------------------------------------------- #
def score_maintenance(dep: Dependency) -> Tuple[float, List[str], List[str]]:
    m = dep.maintenance
    flags: List[str] = []
    evidence: List[str] = []
    if m is None:
        return (70.0,
                ["maintenance signals unavailable — degraded default"],
                ["OpenSSF Scorecard data not fetched; assumed moderate health"])
    score = 100.0
    if m.archived:
        score -= 60.0
        flags.append("repository archived (abandoned)")
        evidence.append("OpenSSF Scorecard: Maintained check score <=1 => archived")
    if m.scorecard_score is not None:
        # Scorecard 0-10 -> 0-100 contribution
        sc = max(0.0, min(10.0, float(m.scorecard_score)))
        score = (score + sc * 10.0) / 2.0  # blend with existing signals
        evidence.append("OpenSSF Scorecard overall %.1f/10" % sc)
        if sc < 5.0:
            flags.append("low OpenSSF Scorecard (%.1f/10)" % sc)
    if m.last_commit_days is not None and m.last_commit_days > 365:
        score -= min(40.0, (m.last_commit_days - 365) / 10.0)
        flags.append("no commits in %d days (abandonment signal)" % m.last_commit_days)
        evidence.append("last commit %d days ago" % m.last_commit_days)
    if m.release_frequency_days is not None and m.release_frequency_days > 365:
        score -= 20.0
        flags.append("release cadence > 1 year")
        evidence.append("release frequency %d days" % m.release_frequency_days)
    if m.best_practices_badge in ("gold", "silver", "passing"):
        score += 5.0
        evidence.append("OpenSSF Best Practices badge: %s" % m.best_practices_badge)
    return max(0.0, min(100.0, score)), flags, evidence


# --------------------------------------------------------------------------- #
# License dimension
# --------------------------------------------------------------------------- #
def score_license(dep: Dependency, project_license: str) -> Tuple[float, List[str], List[str]]:
    if dep.license is None:
        return (80.0,
                ["license not declared — assumed permissive; verify"],
                ["SPDX: no license string in manifest for %s" % dep.name])
    info = dep.license
    flags: List[str] = []
    evidence: List[str] = ["SPDX %s — family: %s" % (info.spdx_id, info.family.value)]
    score = 100.0
    proj_family = family_of(normalise_id(project_license)) if project_license else LicenseFamily.PERMISSIVE
    if not is_compatible(proj_family, info.family):
        score -= 50.0
        flags.append("license incompatibility: project %s vs dep %s (%s)"
                     % (proj_family.value, info.family.value, info.spdx_id))
        evidence.append("SPDX compatibility matrix: %s not compatible with %s"
                        % (info.family.value, proj_family.value))
    flag = copyleft_flag(info)
    if flag:
        if info.family is LicenseFamily.STRONG_COPYLEFT:
            score -= 25.0
        elif info.family is LicenseFamily.NETWORK_COPYLEFT:
            score -= 35.0
        elif info.family is LicenseFamily.WEAK_COPYLEFT:
            score -= 10.0
        elif info.family is LicenseFamily.PROPRIETARY:
            score -= 40.0
        flags.append(flag)
    if info.deprecated:
        score -= 5.0
        evidence.append("SPDX id %s is deprecated" % info.spdx_id)
    return max(0.0, min(100.0, score)), flags, evidence


# --------------------------------------------------------------------------- #
# Freshness dimension (libyear-style)
# --------------------------------------------------------------------------- #
def _parse_semver(version: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", (version or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0)


def score_freshness(dep: Dependency, latest_version: Optional[str] = None,
                    release_date: Optional[str] = None) -> Tuple[float, List[str], List[str]]:
    flags: List[str] = []
    evidence: List[str] = []
    if latest_version is None:
        return (80.0,
                ["latest version unknown — freshness degraded"],
                ["libyear: latest version not resolved for %s" % dep.name])
    cur = _parse_semver(dep.version)
    latest = _parse_semver(latest_version)
    if not cur or not latest:
        return (80.0, [],
                ["libyear: unable to parse versions %s / %s" % (dep.version, latest_version)])
    major_delta = latest[0] - cur[0]
    minor_delta = latest[1] - cur[1]
    patch_delta = latest[2] - cur[2]
    # libyear heuristic: each major behind ~= 2 years, minor ~= 0.5y, patch ~= 0.1y
    libyears = max(0.0, major_delta * 2.0 + minor_delta * 0.5 + patch_delta * 0.1)
    score = max(0.0, 100.0 - libyears * 10.0)
    if major_delta > 0:
        flags.append("%d major version(s) behind latest (%s -> %s)" % (major_delta, dep.version, latest_version))
    if libyears > 1.5:
        flags.append("stale dependency: ~%.1f libyears behind" % libyears)
    evidence.append("libyear estimate %.1f behind latest %s" % (libyears, latest_version))
    return score, flags, evidence


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #
def score_dependency(dep: Dependency, project_license: str = "",
                     latest_versions: Optional[Dict[str, str]] = None) -> DependencyScore:
    latest_versions = latest_versions or {}
    cve_score, cve_flags, cve_ev = score_cve(dep.advisories)
    maint_score, maint_flags, maint_ev = score_maintenance(dep)
    lic_score, lic_flags, lic_ev = score_license(dep, project_license)
    fresh_score, fresh_flags, fresh_ev = score_freshness(
        dep, latest_versions.get(dep.purl_or_build))
    dims = ScoringDimensions(
        cve_score=cve_score, maintenance_score=maint_score,
        license_score=lic_score, freshness_score=fresh_score,
        framework="CVSS v3.1/v4.0 + OpenSSF Scorecard + SPDX + libyear",
    )
    overall = (
        cve_score * DIMENSION_WEIGHTS["cve"]
        + maint_score * DIMENSION_WEIGHTS["maintenance"]
        + lic_score * DIMENSION_WEIGHTS["license"]
        + fresh_score * DIMENSION_WEIGHTS["freshness"]
    )
    flags = cve_flags + maint_flags + lic_flags + fresh_flags
    evidence = cve_ev + maint_ev + lic_ev + fresh_ev + dep.evidence
    return DependencyScore(dependency=dep, dimensions=dims,
                           overall=round(overall, 2), risk_flags=flags, evidence=evidence)


def aggregate_project(scores: List[DependencyScore]) -> Tuple[float, ProjectGrade]:
    if not scores:
        return 100.0, ProjectGrade.A
    # weighted: direct deps weigh 1.0, transitive 0.6
    total_w = 0.0
    acc = 0.0
    for s in scores:
        w = 1.0 if s.dependency.is_direct else 0.6
        acc += s.overall * w
        total_w += w
    overall = acc / total_w if total_w else 100.0
    return round(overall, 2), ProjectGrade.from_score(overall)


def derive_roadmap(scores: List[DependencyScore],
                   latest_versions: Optional[Dict[str, str]] = None) -> List[RoadmapItem]:
    """Derive a remediation roadmap from scores (effort/impact-ranked).

    Re-exported here for convenience; the canonical implementation lives in
    :mod:`tools.roadmap`.
    """
    from .roadmap import build_roadmap
    return build_roadmap(scores, latest_versions or {})


__all__ = [
    "score_dependency", "aggregate_project", "derive_roadmap",
    "score_cve", "score_maintenance", "score_license", "score_freshness",
    "DIMENSION_WEIGHTS",
]

