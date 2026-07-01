"""Regression tests for the SPDX license compliance checker."""
import unittest

from tools.license_checker import (
    check_compatibility, copyleft_flag, family_of, is_compatible,
    normalise_id, resolve,
)
from tools.schema import LicenseFamily


class TestLicenseChecker(unittest.TestCase):

    def test_resolve_mit(self):
        info = resolve("MIT")
        self.assertEqual(info.spdx_id, "MIT")
        self.assertEqual(info.family, LicenseFamily.PERMISSIVE)
        self.assertTrue(info.is_osi_approved)

    def test_normalise_aliases(self):
        self.assertEqual(normalise_id("Apache 2.0"), "Apache-2.0")
        self.assertEqual(normalise_id("BSD"), "BSD-3-Clause")
        self.assertEqual(normalise_id("GPLv3"), "GPL-3.0-only")
        self.assertEqual(normalise_id("the unlicense"), "Unlicense")

    def test_normalise_or_expression_prefers_permissive(self):
        # "MIT OR Apache-2.0" -> first permissive resolved
        self.assertEqual(normalise_id("MIT OR Apache-2.0"), "MIT")

    def test_normalise_and_expression_takes_most_restrictive(self):
        self.assertEqual(normalise_id("MIT AND GPL-3.0"), "GPL-3.0-only")

    def test_unknown_license(self):
        info = resolve("some-fake-license-xyz")
        self.assertEqual(info.family, LicenseFamily.UNKNOWN)

    def test_family_of(self):
        self.assertEqual(family_of("AGPL-3.0-only"), LicenseFamily.NETWORK_COPYLEFT)
        self.assertEqual(family_of("LGPL-3.0-only"), LicenseFamily.WEAK_COPYLEFT)
        self.assertEqual(family_of("MPL-2.0"), LicenseFamily.WEAK_COPYLEFT)

    def test_proprietary_incompatible_with_proprietary_project(self):
        # proprietary project can only use permissive/public-domain deps
        self.assertTrue(is_compatible(LicenseFamily.PROPRIETARY, LicenseFamily.PERMISSIVE))
        self.assertFalse(is_compatible(LicenseFamily.PROPRIETARY, LicenseFamily.STRONG_COPYLEFT))

    def test_permissive_project_accepts_copyleft(self):
        # permissive outbound license tolerates inbound copyleft
        self.assertTrue(is_compatible(LicenseFamily.PERMISSIVE, LicenseFamily.STRONG_COPYLEFT))
        self.assertTrue(is_compatible(LicenseFamily.PERMISSIVE, LicenseFamily.NETWORK_COPYLEFT))

    def test_copyleft_contamination_for_proprietary_project(self):
        # Scenario 2: GPL lib pulled into proprietary product -> incompatible
        results = check_compatibility("BUSL-1.1", ["GPL-3.0"])
        declared, info, compatible = results[0]
        self.assertEqual(info.family, LicenseFamily.STRONG_COPYLEFT)
        self.assertFalse(compatible)

    def test_copyleft_flag_strong(self):
        info = resolve("GPL-3.0-only")
        flag = copyleft_flag(info)
        self.assertIsNotNone(flag)
        self.assertIn("strong-copyleft", flag)

    def test_copyleft_flag_network(self):
        info = resolve("AGPL-3.0-only")
        self.assertIn("network-copyleft", copyleft_flag(info))

    def test_copyleft_flag_permissive_none(self):
        self.assertIsNone(copyleft_flag(resolve("MIT")))


if __name__ == "__main__":
    unittest.main()
