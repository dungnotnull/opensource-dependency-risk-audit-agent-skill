"""Regression tests for the multi-dimensional scoring engine."""
import unittest

from tools.scoring_engine import (
    aggregate_project, score_cve, score_dependency, score_freshness,
    score_license, score_maintenance, DIMENSION_WEIGHTS,
)
from tools.license_checker import resolve
from tools.schema import (
    Advisory, Dependency, Ecosystem, LicenseFamily, MaintenanceHealth,
    Severity,
)


def _dep(name="lib", version="1.0.0", eco=Ecosystem.NPM):
    return Dependency(name=name, ecosystem=eco, version=version, is_direct=True,
                      purl="pkg:%s/%s@%s" % (eco.value, name, version))


class TestScoring(unittest.TestCase):

    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(DIMENSION_WEIGHTS.values()), 1.0, places=6)

    def test_score_cve_clean(self):
        score, flags, ev = score_cve([])
        self.assertEqual(score, 100.0)
        self.assertEqual(flags, [])

    def test_score_cve_critical(self):
        adv = Advisory(id="CVE-1", source="NVD", summary="x", severity=Severity.CRITICAL,
                       cvss_v3=9.8, url="https://nvd/CVE-1")
        score, flags, ev = score_cve([adv])
        self.assertLess(score, 40.0)
        self.assertTrue(any("CRITICAL" in f for f in flags))

    def test_score_cve_fix_discounts_penalty(self):
        adv = Advisory(id="CVE-2", source="OSV", summary="x", severity=Severity.HIGH,
                       cvss_v3=8.0, fixed_versions=["2.0.0"], url="https://osv/CVE-2")
        adv_nofix = Advisory(id="CVE-3", source="OSV", summary="x", severity=Severity.HIGH,
                             cvss_v3=8.0, url="https://osv/CVE-3")
        s_fix, _, _ = score_cve([adv])
        s_nofix, _, _ = score_cve([adv_nofix])
        self.assertGreater(s_fix, s_nofix)

    def test_score_maintenance_archived(self):
        dep = _dep()
        dep.maintenance = MaintenanceHealth(archived=True, scorecard_score=1.0)
        score, flags, ev = score_maintenance(dep)
        self.assertLess(score, 50.0)
        self.assertTrue(any("archived" in f for f in flags))

    def test_score_maintenance_stale_commits(self):
        dep = _dep()
        dep.maintenance = MaintenanceHealth(last_commit_days=400, scorecard_score=7.0)
        score, flags, ev = score_maintenance(dep)
        self.assertLess(score, 100.0)
        self.assertTrue(any("no commits" in f for f in flags))

    def test_score_license_gpl_into_proprietary(self):
        dep = _dep()
        dep.license = resolve("GPL-3.0-only")
        score, flags, ev = score_license(dep, "BUSL-1.1")
        self.assertLess(score, 50.0)
        self.assertTrue(any("incompatibility" in f for f in flags))

    def test_score_license_permissive_ok(self):
        dep = _dep()
        dep.license = resolve("MIT")
        score, flags, ev = score_license(dep, "Apache-2.0")
        self.assertEqual(score, 100.0)

    def test_score_freshness_behind(self):
        dep = _dep("lib", "1.0.0")
        score, flags, ev = score_freshness(dep, latest_version="3.0.0")
        self.assertLess(score, 80.0)
        self.assertTrue(any("major version" in f for f in flags))

    def test_score_freshness_current(self):
        dep = _dep("lib", "1.2.3")
        score, flags, ev = score_freshness(dep, latest_version="1.2.3")
        self.assertEqual(score, 100.0)

    def test_score_dependency_aggregates(self):
        dep = _dep("vuln", "1.0.0")
        dep.advisories = [Advisory(id="CVE-9", source="NVD", summary="x",
                                   severity=Severity.CRITICAL, cvss_v3=9.9,
                                   url="https://x")]
        dep.license = resolve("MIT")
        s = score_dependency(dep, project_license="MIT")
        self.assertLess(s.overall, 60.0)
        # framework field cites named frameworks
        self.assertIn("CVSS", s.dimensions.framework)
        self.assertIn("OpenSSF", s.dimensions.framework)

    def test_aggregate_project_weights_transitive(self):
        d1 = _dep("a", "1.0.0"); d1.license = resolve("MIT")
        d2 = _dep("b", "1.0.0"); d2.is_direct = False; d2.license = resolve("MIT")
        s1 = score_dependency(d1, "MIT"); s2 = score_dependency(d2, "MIT")
        overall, grade = aggregate_project([s1, s2])
        self.assertGreater(overall, 80.0)


if __name__ == "__main__":
    unittest.main()
