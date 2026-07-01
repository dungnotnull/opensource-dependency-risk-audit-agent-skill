"""Regression tests for the remediation roadmap generator."""
import unittest

from tools.license_checker import resolve
from tools.roadmap import build_roadmap
from tools.scoring_engine import score_dependency
from tools.schema import (
    Advisory, Dependency, Ecosystem, MaintenanceHealth, RemediationAction,
    Severity,
)


def _scored(name, version, advisories=None, license_id=None, archived=False,
            latest=None, project_license="MIT"):
    dep = Dependency(name=name, ecosystem=Ecosystem.NPM, version=version,
                     is_direct=True, purl="pkg:npm/%s@%s" % (name, version))
    dep.advisories = advisories or []
    if license_id:
        dep.license = resolve(license_id)
    if archived:
        dep.maintenance = MaintenanceHealth(archived=True, scorecard_score=1.0)
    latest_map = {"pkg:npm/%s@%s" % (name, version): latest} if latest else {}
    return score_dependency(dep, project_license=project_license,
                            latest_versions=latest_map)


class TestRoadmap(unittest.TestCase):

    def test_critical_with_fix_yields_upgrade(self):
        adv = Advisory(id="CVE-1", source="NVD", summary="x", severity=Severity.CRITICAL,
                       cvss_v3=9.8, fixed_versions=["2.0.0"], url="https://x")
        s = _scored("lib", "1.0.0", advisories=[adv], latest="2.0.0")
        items = build_roadmap([s], {"pkg:npm/lib@1.0.0": "2.0.0"})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].action, RemediationAction.UPGRADE)
        self.assertEqual(items[0].to_version, "2.0.0")

    def test_critical_no_fix_yields_replace(self):
        adv = Advisory(id="CVE-2", source="NVD", summary="x", severity=Severity.CRITICAL,
                       cvss_v3=9.9, url="https://x")
        s = _scored("lib", "1.0.0", advisories=[adv])
        items = build_roadmap([s])
        self.assertEqual(items[0].action, RemediationAction.REPLACE)

    def test_abandoned_yields_replace(self):
        s = _scored("dead", "1.0.0", archived=True)
        items = build_roadmap([s])
        self.assertEqual(items[0].action, RemediationAction.REPLACE)

    def test_gpl_yields_replace(self):
        s = _scored("copyleft", "1.0.0", license_id="GPL-3.0-only",
                    project_license="BUSL-1.1")
        items = build_roadmap([s])
        self.assertEqual(items[0].action, RemediationAction.REPLACE)

    def test_lgpl_yields_add_exception(self):
        s = _scored("weak", "1.0.0", license_id="LGPL-3.0-only",
                    project_license="MIT")
        items = build_roadmap([s])
        self.assertEqual(items[0].action, RemediationAction.ADD_EXCEPTION)

    def test_stale_yields_upgrade(self):
        s = _scored("stale", "1.0.0", latest="2.5.0")
        items = build_roadmap([s], {"pkg:npm/stale@1.0.0": "2.5.0"})
        self.assertEqual(items[0].action, RemediationAction.UPGRADE)

    def test_low_severity_yields_accept(self):
        adv = Advisory(id="CVE-3", source="NVD", summary="x", severity=Severity.LOW,
                       cvss_v3=2.1, url="https://x")
        s = _scored("low", "1.0.0", advisories=[adv])
        items = build_roadmap([s])
        self.assertEqual(items[0].action, RemediationAction.ACCEPT)

    def test_impact_ratio_orders_roadmap(self):
        # Scenario 6: minimal-change plan -> highest impact_ratio first
        adv_hi = Advisory(id="CVE-H", source="NVD", summary="x", severity=Severity.HIGH,
                          cvss_v3=8.0, fixed_versions=["2.0.0"], url="https://x")
        adv_lo = Advisory(id="CVE-L", source="NVD", summary="x", severity=Severity.LOW,
                          cvss_v3=2.0, url="https://x")
        s_hi = _scored("hi", "1.0.0", advisories=[adv_hi], latest="2.0.0")
        s_lo = _scored("lo", "1.0.0", advisories=[adv_lo])
        items = build_roadmap([s_lo, s_hi],
                              {"pkg:npm/hi@1.0.0": "2.0.0"})
        # high-impact upgrade should rank before the low accept (ratio 0 > 0, but
        # risk_reduction ordering breaks the tie in favour of the upgrade)
        self.assertEqual(items[0].dependency_name, "hi")

    def test_effort_scales_with_major_delta(self):
        adv = Advisory(id="CVE-M", source="NVD", summary="x", severity=Severity.HIGH,
                       cvss_v3=8.0, fixed_versions=["5.0.0"], url="https://x")
        s = _scored("lib", "1.0.0", advisories=[adv], latest="5.0.0")
        items = build_roadmap([s], {"pkg:npm/lib@1.0.0": "5.0.0"})
        # 4 major versions behind -> effort >= 5
        self.assertGreaterEqual(items[0].effort, 5)


if __name__ == "__main__":
    unittest.main()
