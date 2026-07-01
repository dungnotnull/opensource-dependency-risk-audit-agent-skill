# -*- coding: utf-8 -*-
"""SBOM builder — converts a project manifest into a CycloneDX/SPDX-style
component list (:class:`tools.schema.Dependency`).

Supported manifest types (auto-detected by filename and content):

* ``package.json``            ? npm
* ``package-lock.json``       ? npm (resolved set, includes transitive)
* ``requirements.txt``        ? PyPI (incl. ``-e`` and ``#`` comments, ``==``/``>=``)
* ``pyproject.toml``          ? PyPI (``[project.dependencies]`` / PEP 621)
* ``pom.xml``                 ? Maven (direct + ``<dependencyManagement>``)
* ``Cargo.toml``              ? Cargo (``[dependencies]`` / ``[dev-dependencies]``)
* ``go.mod``                  ? Go modules (``require`` blocks)

The builder performs pure parsing — no network calls — so it is deterministic
and safe to unit-test. License detection is deferred to
:mod:`tools.license_checker`; here we only record the declared license string
when present in the manifest.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Dict, Iterable, List, Optional, Tuple

from .schema import Dependency, Ecosystem, LicenseFamily, LicenseInfo


# --------------------------------------------------------------------------- #
# Manifest detection
# --------------------------------------------------------------------------- #
MANIFEST_RULES: List[Tuple[str, Ecosystem]] = [
    ("package.json", Ecosystem.NPM),
    ("package-lock.json", Ecosystem.NPM),
    ("requirements.txt", Ecosystem.PYPI),
    ("pyproject.toml", Ecosystem.PYPI),
    ("Pipfile", Ecosystem.PYPI),
    ("pom.xml", Ecosystem.MAVEN),
    ("Cargo.toml", Ecosystem.CARGO),
    ("go.mod", Ecosystem.GO),
]


def detect_ecosystem(path: str) -> Ecosystem:
    base = os.path.basename(path).lower()
    for name, eco in MANIFEST_RULES:
        if base == name.lower():
            return eco
    # fall back to content sniffing
    try:
        with open(path, encoding="utf-8-sig") as f:
            head = f.read(2048)
    except OSError:
        return Ecosystem.UNKNOWN
    if '"dependencies"' in head and '"name"' in head:
        return Ecosystem.NPM
    if "<project" in head and "<dependencies>" in head:
        return Ecosystem.MAVEN
    if "[package]" in head or "[dependencies]" in head:
        if "name = " in head and 'version = "' in head:
            return Ecosystem.CARGO
        return Ecosystem.PYPI
    if "module " in head and "require " in head:
        return Ecosystem.GO
    return Ecosystem.UNKNOWN


# --------------------------------------------------------------------------- #
# PURL helpers
# --------------------------------------------------------------------------- #
def build_purl(ecosystem: Ecosystem, name: str, version: str) -> str:
    ns = ""
    if ecosystem is Ecosystem.MAVEN and ":" in name:
        group, artifact = name.split(":", 1)
        ns = group + "/"
        name = artifact
    return "pkg:%s/%s%s@%s" % (ecosystem.value, ns, name, version)


# --------------------------------------------------------------------------- #
# NPM
# --------------------------------------------------------------------------- #
def parse_package_json(path: str) -> List[Dependency]:
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    project_name = data.get("name", os.path.basename(os.path.dirname(path)) or "project")
    deps: List[Dependency] = []
    declared_license = data.get("license")
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            version = _npm_resolved_version(spec)
            d = Dependency(
                name=name, ecosystem=Ecosystem.NPM, version=version,
                is_direct=True,
                purl=build_purl(Ecosystem.NPM, name, version),
                evidence=["parsed from package.json section: %s" % section],
            )
            deps.append(d)
    # transitive from lockfile if co-located
    lock_path = os.path.join(os.path.dirname(path), "package-lock.json")
    if os.path.exists(lock_path):
        deps = _merge_lock_transitive(deps, lock_path)
    _ = project_name  # reserved for report naming in harness
    return deps


def _npm_resolved_version(spec: str) -> str:
    # spec like "^1.2.3", "~1.2.0", ">=2.0.0", "1.x", "*"
    m = re.search(r"\d+(?:\.\d+){0,2}(?:[-+][\w.]+)?", spec or "")
    return m.group(0) if m else spec.strip("^~>=< ")


def _merge_lock_transitive(direct: List[Dependency], lock_path: str) -> List[Dependency]:
    with open(lock_path, encoding="utf-8-sig") as f:
        lock = json.load(f)
    by_name = {d.name: d for d in direct}
    packages = lock.get("packages") or {}
    # lockfile v2/v3 uses "node_modules/x" keys
    for key, meta in packages.items():
        if not key.startswith("node_modules/"):
            continue
        name = key.split("node_modules/", 1)[1]
        if not name:
            continue
        version = meta.get("version", "")
        if name in by_name:
            by_name[name].version = version
            by_name[name].purl = build_purl(Ecosystem.NPM, name, version)
            by_name[name].evidence.append("resolved via package-lock.json")
        else:
            by_name[name] = Dependency(
                name=name, ecosystem=Ecosystem.NPM, version=version,
                is_direct=False,
                purl=build_purl(Ecosystem.NPM, name, version),
                evidence=["parsed from package-lock.json (transitive)"],
            )
    return list(by_name.values())


# --------------------------------------------------------------------------- #
# PyPI
# --------------------------------------------------------------------------- #
_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)"            # name
    r"\s*(?:\[[^\]]*\])?"                # optional extras [x,y]
    r"\s*(?:([=<>!~]=|=|~=)?\s*([^\s;#]+))?"  # operator + version
)


def parse_requirements(path: str) -> List[Dependency]:
    deps: List[Dependency] = []
    with open(path, encoding="utf-8-sig") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                # skip -r / -e includes and bare flags
                continue
            if line.startswith("git+") or "://" in line:
                continue
            m = _REQ_LINE.match(line)
            if not m:
                continue
            name = m.group(1)
            op = m.group(2) or ""
            ver = m.group(3) or ""
            version = _pypi_clean_version(ver)
            deps.append(Dependency(
                name=_normalise_pypi_name(name), ecosystem=Ecosystem.PYPI,
                version=version, is_direct=True,
                purl=build_purl(Ecosystem.PYPI, name, version),
                evidence=["parsed from requirements.txt (op=%s)" % op],
            ))
    return deps


def _pypi_clean_version(ver: str) -> str:
    ver = ver.strip().strip("'\"")
    # strip trailing environment markers
    ver = ver.split(";")[0].strip()
    m = re.search(r"\d+(?:\.\d+){0,2}[a-zA-Z0-9.+\-]*", ver)
    return m.group(0) if m else ver


def _normalise_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_pyproject(path: str) -> List[Dependency]:
    # minimal TOML parser sufficient for dependency lists (no 3rd-party dep)
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    deps: List[Dependency] = []
    # PEP 621 [project] dependencies = [ ... ]
    in_deps = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("dependencies") and "=" in s and "[" in s:
            in_deps = True
            continue
        if in_deps:
            if s.startswith("]"):
                in_deps = False
                continue
            m = re.match(r'"([^"]+)"', s)
            if m:
                raw = m.group(1)
                nm = re.match(r"([A-Za-z0-9_.\-]+)", raw)
                if not nm:
                    continue
                name = nm.group(1)
                ver = _pypi_clean_version(raw[len(name):])
                deps.append(Dependency(
                    name=_normalise_pypi_name(name), ecosystem=Ecosystem.PYPI,
                    version=ver, is_direct=True,
                    purl=build_purl(Ecosystem.PYPI, name, ver),
                    evidence=["parsed from pyproject.toml [project.dependencies]"],
                ))
    return deps


# --------------------------------------------------------------------------- #
# Maven
# --------------------------------------------------------------------------- #
def parse_pom(path: str) -> List[Dependency]:
    tree = ET.parse(path)
    root = tree.getroot()
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"
    # capture properties for ${...} substitution
    props: Dict[str, str] = {}
    props_el = root.find(ns + "properties")
    if props_el is not None:
        for child in props_el:
            tag = child.tag.replace(ns, "")
            props[tag] = (child.text or "").strip()

    def resolve(val: str) -> str:
        def repl(m):
            return props.get(m.group(1), m.group(0))
        return re.sub(r"\$\{([^}]+)\}", repl, val or "")

    deps: List[Dependency] = []
    deps_root = root.find(ns + "dependencies")
    dm = root.find(ns + "dependencyManagement")
    sections = []
    if deps_root is not None:
        sections.append(deps_root)
    if dm is not None:
        dm_deps = dm.find(ns + "dependencies")
        if dm_deps is not None:
            sections.append(dm_deps)
    seen = set()
    for section in sections:
        for dep in section.findall(ns + "dependency"):
            gid = resolve((dep.findtext(ns + "groupId") or "").strip())
            aid = resolve((dep.findtext(ns + "artifactId") or "").strip())
            ver = resolve((dep.findtext(ns + "version") or "").strip())
            scope = (dep.findtext(ns + "scope") or "compile").strip()
            coord = "%s:%s" % (gid, aid)
            if coord in seen:
                continue
            seen.add(coord)
            d = Dependency(
                name=coord, ecosystem=Ecosystem.MAVEN, version=ver,
                is_direct=(scope in ("compile", "runtime", "")),
                purl=build_purl(Ecosystem.MAVEN, coord, ver),
                evidence=["parsed from pom.xml scope=%s" % scope],
            )
            deps.append(d)
    return deps


# --------------------------------------------------------------------------- #
# Cargo
# --------------------------------------------------------------------------- #
def parse_cargo(path: str) -> List[Dependency]:
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    deps: List[Dependency] = []
    section = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            continue
        if section not in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]"):
            continue
        m = re.match(r'([A-Za-z0-9_\-]+)\s*=\s*"([^"]+)"', s)
        if not m:
            # table form: name = { version = "1.0", ... }
            m2 = re.match(r'([A-Za-z0-9_\-]+)\s*=\s*\{.*?version\s*=\s*"([^"]+)"', s)
            if not m2:
                continue
            name, version = m2.group(1), m2.group(2)
        else:
            name, version = m.group(1), m.group(2)
        deps.append(Dependency(
            name=name, ecosystem=Ecosystem.CARGO, version=version,
            is_direct=(section == "[dependencies]"),
            purl=build_purl(Ecosystem.CARGO, name, version),
            evidence=["parsed from Cargo.toml section %s" % section],
        ))
    return deps


# --------------------------------------------------------------------------- #
# Go
# --------------------------------------------------------------------------- #
def parse_gomod(path: str) -> List[Dependency]:
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    deps: List[Dependency] = []
    in_require = False
    for line in text.splitlines():
        s = line.strip()
        if s == "require (":
            in_require = True
            continue
        if in_require and s == ")":
            in_require = False
            continue
        if s.startswith("require "):
            s = s[len("require "):]
        m = re.match(r"([^\s]+)\s+v([0-9][\w.\-+]*)", s)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        deps.append(Dependency(
            name=name, ecosystem=Ecosystem.GO, version="v" + version,
            is_direct=not (in_require and "// indirect" in s),
            purl=build_purl(Ecosystem.GO, name, "v" + version),
            evidence=["parsed from go.mod"],
        ))
    return deps


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
PARSERS = {
    Ecosystem.NPM: lambda p: parse_package_json(p),
    Ecosystem.PYPI: lambda p: parse_pyproject(p) if os.path.basename(p).lower() == "pyproject.toml"
                    else (parse_pipfile(p) if os.path.basename(p).lower() == "pipfile"
                          else parse_requirements(p)),
    Ecosystem.MAVEN: parse_pom,
    Ecosystem.CARGO: parse_cargo,
    Ecosystem.GO: parse_gomod,
}


def parse_pipfile(path: str) -> List[Dependency]:
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    deps: List[Dependency] = []
    section = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            continue
        if section not in ("[packages]", "[dev-packages]"):
            continue
        m = re.match(r'([A-Za-z0-9_.\-]+)\s*=\s*"?([^"\s,]*)"?', s)
        if not m:
            continue
        name, ver = m.group(1), _pypi_clean_version(m.group(2).lstrip("=<>!~"))
        deps.append(Dependency(
            name=_normalise_pypi_name(name), ecosystem=Ecosystem.PYPI, version=ver,
            is_direct=(section == "[packages]"),
            purl=build_purl(Ecosystem.PYPI, name, ver),
            evidence=["parsed from Pipfile section %s" % section],
        ))
    return deps


def build_sbom(path: str) -> List[Dependency]:
    """Parse a single manifest file into a list of :class:`Dependency`."""
    eco = detect_ecosystem(path)
    if eco is Ecosystem.UNKNOWN:
        raise ValueError("Unsupported or unrecognised manifest: %s" % path)
    parser = PARSERS[eco]
    deps = parser(path)
    if not deps:
        raise ValueError("No dependencies parsed from %s" % path)
    return deps


def build_sbom_from_dir(directory: str) -> List[Dependency]:
    """Scan a directory and build the SBOM from the first recognised manifest."""
    for name, eco in MANIFEST_RULES:
        candidate = os.path.join(directory, name)
        if os.path.exists(candidate):
            return build_sbom(candidate)
    raise FileNotFoundError("No supported manifest found in %s" % directory)


__all__ = [
    "build_sbom", "build_sbom_from_dir", "detect_ecosystem", "build_purl",
    "parse_package_json", "parse_requirements", "parse_pyproject",
    "parse_pipfile", "parse_pom", "parse_cargo", "parse_gomod",
]

