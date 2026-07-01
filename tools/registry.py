# -*- coding: utf-8 -*-
"""Ecosystem registry enrichment clients.

Resolve the latest published version and declared license for each dependency
by querying the ecosystem registries (npm registry, PyPI JSON API, Maven
Central, crates.io, pkg.go.dev). These feeds feed the freshness dimension
(libyear) and the license dimension (SPDX). Offline-safe: returns empty
dicts and records limitations.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from . import http
from .schema import Dependency, Ecosystem, LicenseInfo
from .license_checker import resolve as resolve_license


def _npm_registry_url(name: str) -> str:
    # scoped: @scope/name -> @scope%2Fname
    return "https://registry.npmjs.org/%s" % name.replace("/", "%2F")


def fetch_npm_metadata(dep: Dependency) -> Optional[dict]:
    try:
        return http.get_json(_npm_registry_url(dep.name))
    except http.FetchError:
        return None


def fetch_npm_latest(deps: List[Dependency]) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    latest: Dict[str, str] = {}
    licenses: Dict[str, str] = {}
    limitations: List[str] = []
    for dep in deps:
        if dep.ecosystem is not Ecosystem.NPM:
            continue
        meta = fetch_npm_metadata(dep)
        if not meta:
            limitations.append("npm registry lookup failed for %s" % dep.name)
            continue
        dist_tags = meta.get("dist-tags", {}) or {}
        latest_version = dist_tags.get("latest")
        if latest_version:
            latest[dep.purl_or_build] = latest_version
        lic = meta.get("license")
        if lic:
            licenses[dep.purl_or_build] = lic if isinstance(lic, str) else \
                (lic.get("type") if isinstance(lic, dict) else str(lic))
        # also expose repository url for Scorecard
        repo = meta.get("repository")
        if isinstance(repo, dict) and repo.get("url"):
            dep.repository_url = _normalise_git_url(repo["url"])
    return latest, licenses, limitations


def fetch_pypi_latest(deps: List[Dependency]) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    latest: Dict[str, str] = {}
    licenses: Dict[str, str] = {}
    limitations: List[str] = []
    for dep in deps:
        if dep.ecosystem is not Ecosystem.PYPI:
            continue
        url = "https://pypi.org/pypi/%s/json" % dep.name
        try:
            data = http.get_json(url)
        except http.FetchError:
            limitations.append("PyPI lookup failed for %s" % dep.name)
            continue
        info = (data or {}).get("info", {}) or {}
        if info.get("version"):
            latest[dep.purl_or_build] = info["version"]
        classifiers = info.get("classifiers", []) or []
        lic = info.get("license") or _license_from_classifiers(classifiers)
        if lic:
            licenses[dep.purl_or_build] = lic
        if info.get("home_page"):
            dep.repository_url = _normalise_git_url(info["home_page"])
    return latest, licenses, limitations


def fetch_cargo_latest(deps: List[Dependency]) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    latest: Dict[str, str] = {}
    licenses: Dict[str, str] = {}
    limitations: List[str] = []
    for dep in deps:
        if dep.ecosystem is not Ecosystem.CARGO:
            continue
        url = "https://crates.io/api/v1/crates/%s" % dep.name
        try:
            data = http.get_json(url, headers={"User-Agent": "opensource-dependency-risk-audit"})
        except http.FetchError:
            limitations.append("crates.io lookup failed for %s" % dep.name)
            continue
        crate = (data or {}).get("crate", {}) or {}
        if crate.get("max_stable_version"):
            latest[dep.purl_or_build] = crate["max_stable_version"]
        if crate.get("repository"):
            dep.repository_url = crate["repository"]
        # crates.io does not surface a single license string; left to Cargo.toml
    return latest, licenses, limitations


def fetch_maven_latest(deps: List[Dependency]) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    latest: Dict[str, str] = {}
    limitations: List[str] = []
    for dep in deps:
        if dep.ecosystem is not Ecosystem.MAVEN or ":" not in dep.name:
            continue
        group, artifact = dep.name.split(":", 1)
        url = ("https://search.maven.org/solrsearch/select?q=g:%s+AND+a:%s&rows=1&wt=json"
               % (group, artifact))
        try:
            data = http.get_json(url)
        except http.FetchError:
            limitations.append("Maven Central lookup failed for %s" % dep.name)
            continue
        docs = (data or {}).get("response", {}).get("docs", []) or []
        if docs and docs[0].get("latestVersion"):
            latest[dep.purl_or_build] = docs[0]["latestVersion"]
    return latest, {}, limitations


def fetch_go_latest(deps: List[Dependency]) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    # pkg.go.dev does not provide a stable JSON latest-version endpoint.
    # We proxy to the Go module proxy "latest" info.
    latest: Dict[str, str] = {}
    limitations: List[str] = []
    for dep in deps:
        if dep.ecosystem is not Ecosystem.GO:
            continue
        url = "https://proxy.golang.org/%s/@latest" % dep.name
        try:
            data = http.get_json(url)
        except http.FetchError:
            limitations.append("Go proxy lookup failed for %s" % dep.name)
            continue
        if (data or {}).get("Version"):
            latest[dep.purl_or_build] = data["Version"]
    return latest, {}, limitations


def enrich(deps: List[Dependency]) -> Tuple[Dict[str, str], List[str]]:
    """Resolve latest versions + declared licenses for all deps.

    Returns (latest_versions, limitations). Mutates ``dep.license`` and
    ``dep.repository_url`` in place.
    """
    latest: Dict[str, str] = {}
    licenses: Dict[str, str] = {}
    limitations: List[str] = []
    for fetcher in (fetch_npm_latest, fetch_pypi_latest, fetch_cargo_latest,
                    fetch_maven_latest, fetch_go_latest):
        try:
            lv, lic, lim = fetcher(deps)
        except Exception as e:  # pragma: no cover - defensive
            limitations.append("%s failed: %s" % (fetcher.__name__, e))
            continue
        latest.update(lv)
        licenses.update(lic)
        limitations.extend(lim)
    for dep in deps:
        declared = licenses.get(dep.purl_or_build)
        if declared and dep.license is None:
            dep.license = resolve_license(declared)
            dep.evidence.append("license resolved from %s registry: %s"
                                % (dep.ecosystem.value, declared))
    return latest, limitations


def _license_from_classifiers(classifiers: List[str]) -> Optional[str]:
    for c in classifiers:
        if c.startswith("License ::"):
            # e.g. "License :: OSI Approved :: MIT License"
            tail = c.split("::")[-1].strip()
            return tail
    return None


def _normalise_git_url(url: str) -> Optional[str]:
    if not url:
        return None
    url = url.strip()
    url = url.replace("git+", "").replace("git://", "https://")
    url = re.sub(r"\.git$", "", url)
    # ssh git@github.com:org/repo -> https
    m = re.match(r"git@([^:]+):(.+)", url)
    if m:
        url = "https://%s/%s" % (m.group(1), m.group(2))
    return url


__all__ = ["enrich", "fetch_npm_latest", "fetch_pypi_latest", "fetch_cargo_latest",
           "fetch_maven_latest", "fetch_go_latest"]
