# -*- coding: utf-8 -*-
"""Remediation roadmap generator.

Given a list of scored dependencies, produce a prioritized, effort x impact
roadmap (:class:`tools.schema.RoadmapItem`). The roadmap is sorted by
``impact_ratio`` (risk-reduction / effort) so the "minimal-change" scenario
(Scenario 6 in ``tests/test-scenarios.md``) gets the highest-leverage fix first.

Remediation action selection rules (all grounded in named frameworks):

* Critical/High CVE with a published fixed version ? **upgrade**.
* Critical/High CVE with no fix, or abandoned dependency ? **replace**.
* Strong/network copyleft incompatibility ? **replace** or **add-exception**.
* Stale but healthy dep (libyears > 1.5) ? **upgrade**.
* Low-severity / no fix available ? **accept** (document the residual risk).
* Version not pinned and advisories exist ? **pin**.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from .schema import (
    Advisory, Dependency, DependencyScore, LicenseFamily, RemediationAction,
    RoadmapItem, Severity,
)


def _effort_for_upgrade(major_delta: int) -> int:
    if major_delta <= 0:
        return 1
    if major_delta == 1:
        return 2
    if major_delta == 2:
        return 3
    return 5


def _risk_reduction(score: DependencyScore, action: RemediationAction) -> int:
    """Estimate how many overall-score points the action recovers."""
    if action is RemediationAction.ACCEPT:
        return 0
    if action is RemediationAction.PIN:
        return 5
    if action is RemediationAction.ADD_EXCEPTION:
        return int(score.dimensions.license_score * 0.3)
    # upgrade / replace / remove recover most of the lost score
    lost = 100.0 - score.overall
    recovery = lost * 0.8 if action is RemediationAction.UPGRADE else lost * 0.9
    return int(min(100, max(1, recovery)))


def _pick_action(score: DependencyScore, latest_versions: Dict[str, str]) -> Optional[tuple]:
    dep = score.dependency
    active = [a for a in dep.advisories if not a.withdrawn]
    worst = max((a.severity for a in active), default=Severity.NONE,
                key=lambda s: list(Severity).index(s))
    has_fix = any(a.fixed_versions for a in active)
    abandoned = dep.maintenance is not None and (
        dep.maintenance.archived or
        (dep.maintenance.scorecard_score is not None and dep.maintenance.scorecard_score < 3))
    lic_family = dep.license.family if dep.license else LicenseFamily.UNKNOWN

    latest = latest_versions.get(dep.purl_or_build)
    major_delta = 0
    if latest:
        cur = _semver_major(dep.version)
        nxt = _semver_major(latest)
        major_delta = max(0, nxt - cur)

    # priority 1: critical/high CVE with fix -> upgrade
    if worst in (Severity.CRITICAL, Severity.HIGH) and has_fix:
        return RemediationAction.UPGRADE, latest or _first_fix(dep.advisories), \
               "Critical/High CVE with published fix (CVSS v3.1/v4.0)"
    # priority 2: abandoned or unfixable critical -> replace
    if worst is Severity.CRITICAL and not has_fix:
        return RemediationAction.REPLACE, None, \
               "Critical CVE with no published fix — replace dependency"
    if abandoned:
        return RemediationAction.REPLACE, None, \
               "Dependency abandoned (OpenSSF Scorecard Maintained <3 / archived)"
    # priority 3: copyleft contamination
    if lic_family in (LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT):
        return RemediationAction.REPLACE, None, \
               "%s license incompatible with project (SPDX copyleft matrix)" % lic_family.value
    if lic_family is LicenseFamily.PROPRIETARY:
        return RemediationAction.REPLACE, None, \
               "Proprietary/restricted license — replace with OSS alternative"
    # priority 4: weak copyleft -> add exception (documented)
    if lic_family is LicenseFamily.WEAK_COPYLEFT:
        return RemediationAction.ADD_EXCEPTION, None, \
               "Weak copyleft (LGPL/MPL) — add documented exception or isolate"
    # priority 5: stale but healthy -> upgrade
    if major_delta > 0 and score.dimensions.freshness_score < 85:
        return RemediationAction.UPGRADE, latest, \
               "Stale dependency (~libyears behind) — upgrade to latest"
    # priority 6: medium CVE with fix -> upgrade (lower priority)
    if worst is Severity.MEDIUM and has_fix:
        return RemediationAction.UPGRADE, latest or _first_fix(dep.advisories), \
               "Medium CVE with published fix"
    # priority 7: unpinned + advisories -> pin
    if active and not _is_pinned(dep.version):
        return RemediationAction.PIN, dep.version, \
               "Version not pinned and advisories exist — pin to a safe version"
    # priority 8: low/no risk residual -> accept
    if active:
        return RemediationAction.ACCEPT, None, \
               "Residual low risk with no fix — accept and document"
    return None


def _semver_major(v: str) -> int:
    import re
    m = re.match(r"v?(\d+)", v or "")
    return int(m.group(1)) if m else 0


def _first_fix(advisories: List[Advisory]) -> Optional[str]:
    for a in advisories:
        if a.fixed_versions:
            return a.fixed_versions[-1]
    return None


def _is_pinned(version: str) -> bool:
    return bool(version) and not any(op in version for op in ("^", "~", ">", "<", "*"))


def build_roadmap(scores: List[DependencyScore],
                  latest_versions: Optional[Dict[str, str]] = None) -> List[RoadmapItem]:
    latest_versions = latest_versions or {}
    items: List[RoadmapItem] = []
    for score in scores:
        decision = _pick_action(score, latest_versions)
        if decision is None:
            continue
        action, to_version, rationale = decision
        eff = _effort_for_upgrade(_semver_major((to_version or score.dependency.version))
                                  - _semver_major(score.dependency.version)) \
            if action is RemediationAction.UPGRADE and to_version else 1
        if action is RemediationAction.REPLACE:
            eff = max(3, eff + 2)
        if action is RemediationAction.ACCEPT:
            eff = 1
        item = RoadmapItem(
            dependency_name=score.dependency.name,
            action=action,
            rationale=rationale,
            from_version=score.dependency.version,
            to_version=to_version,
            effort=eff,
            risk_reduction=_risk_reduction(score, action),
            evidence=[e for e in score.evidence[:3]],
        )
        items.append(item)
    # sort by impact_ratio desc, then risk_reduction desc
    items.sort(key=lambda i: (-i.impact_ratio, -i.risk_reduction))
    return items


__all__ = ["build_roadmap"]
