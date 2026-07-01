"""Regression tests for the SBOM builder across all supported ecosystems."""
import os
import unittest

from tools.sbom_builder import (
    build_sbom, build_sbom_from_dir, detect_ecosystem, build_purl,
)
from tools.schema import Ecosystem

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


class TestSbomBuilder(unittest.TestCase):

    def test_detect_npm(self):
        self.assertEqual(detect_ecosystem(os.path.join(FIX, "package.json")), Ecosystem.NPM)

    def test_detect_pypi(self):
        self.assertEqual(detect_ecosystem(os.path.join(FIX, "requirements.txt")), Ecosystem.PYPI)

    def test_detect_maven(self):
        self.assertEqual(detect_ecosystem(os.path.join(FIX, "pom.xml")), Ecosystem.MAVEN)

    def test_detect_cargo(self):
        self.assertEqual(detect_ecosystem(os.path.join(FIX, "Cargo.toml")), Ecosystem.CARGO)

    def test_detect_go(self):
        self.assertEqual(detect_ecosystem(os.path.join(FIX, "go.mod")), Ecosystem.GO)

    def test_parse_package_json(self):
        deps = build_sbom(os.path.join(FIX, "package.json"))
        names = {d.name for d in deps}
        self.assertIn("lodash", names)
        self.assertIn("express", names)
        self.assertIn("left-pad", names)
        self.assertTrue(all(d.ecosystem is Ecosystem.NPM for d in deps))
        # mocha is a dev dependency but still direct
        mocha = next(d for d in deps if d.name == "mocha")
        self.assertTrue(mocha.is_direct)
        # version resolved from caret spec
        lodash = next(d for d in deps if d.name == "lodash")
        self.assertEqual(lodash.version, "4.17.4")
        self.assertTrue(lodash.purl and lodash.purl.startswith("pkg:npm/lodash@"))

    def test_parse_requirements(self):
        deps = build_sbom(os.path.join(FIX, "requirements.txt"))
        names = {d.name for d in deps}
        self.assertIn("requests", names)
        self.assertIn("flask", names)
        # pypi names normalised to lowercase-hyphen
        self.assertIn("django", names)
        req = next(d for d in deps if d.name == "requests")
        self.assertEqual(req.version, "2.27.1")
        # git+ and comment lines are skipped
        self.assertFalse(any("example" in d.name for d in deps))
        # empty version allowed for unpinned
        numpy = next(d for d in deps if d.name == "numpy")
        self.assertEqual(numpy.version, "")

    def test_parse_cargo(self):
        deps = build_sbom(os.path.join(FIX, "Cargo.toml"))
        serde = next(d for d in deps if d.name == "serde")
        self.assertEqual(serde.version, "1.0.130")
        self.assertTrue(serde.is_direct)
        criterion = next(d for d in deps if d.name == "criterion")
        self.assertFalse(criterion.is_direct)

    def test_parse_pom_with_property_substitution(self):
        deps = build_sbom(os.path.join(FIX, "pom.xml"))
        jackson = next(d for d in deps if "jackson-databind" in d.name)
        # ${junit.version} = 5.7.0 must be substituted
        self.assertEqual(jackson.version, "5.7.0")
        commons = next(d for d in deps if "commons-lang3" in d.name)
        self.assertEqual(commons.version, "3.11")
        # group:artifact coordinates preserved
        self.assertEqual(commons.name, "org.apache.commons:commons-lang3")
        # test-scoped junit is not direct
        junit = next(d for d in deps if d.name == "junit:junit")
        self.assertFalse(junit.is_direct)

    def test_parse_go_mod(self):
        deps = build_sbom(os.path.join(FIX, "go.mod"))
        gin = next(d for d in deps if "gin-gonic" in d.name)
        self.assertEqual(gin.version, "v1.7.7")
        self.assertTrue(gin.is_direct)
        pq = next(d for d in deps if "lib/pq" in d.name)
        self.assertFalse(pq.is_direct)

    def test_build_purl_maven_namespaced(self):
        self.assertEqual(
            build_purl(Ecosystem.MAVEN, "org.apache.commons:commons-lang3", "3.11"),
            "pkg:maven/org.apache.commons/commons-lang3@3.11",
        )

    def test_build_purl_npm(self):
        self.assertEqual(build_purl(Ecosystem.NPM, "lodash", "4.17.4"),
                         "pkg:npm/lodash@4.17.4")

    def test_build_sbom_from_dir(self):
        deps = build_sbom_from_dir(FIX)
        # directory has multiple manifests; first in MANIFEST_RULES order wins
        self.assertTrue(len(deps) > 0)

    def test_unsupported_manifest_raises(self):
        with self.assertRaises(ValueError):
            build_sbom(os.path.join(FIX, "..", "conftest.py"))


if __name__ == "__main__":
    unittest.main()
