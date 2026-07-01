# -*- coding: utf-8 -*-
"""Advisory feed clients for CVE / GHSA / OSV / OpenSSF Scorecard.

Each client is an isolated function returning a list of
:class:`tools.schema.Advisory` (or maintenance signals for Scorecard). The
clients hit the public REST APIs:

* OSV.dev            — https://api.osv.dev/v1/query  (batch query by purl)
* GitHub Advisory DB — https://api.github.com/graphql/advisories (REST mirror used)
* NVD                — https://services.nvd.nist.gov/rest/json/cves/2.0
* OpenSSF Scorecard  — https://api.securityscorecards.dev/v1/score

All clients degrade gracefully: on network error they return an empty list and
append a limitation note (collected by the harness). An optional ``api_token``
(NVD/GitHub) is read from environment variables so production runs get full
rate-limit headroom without hard-coding secrets.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from . import http
from .schema import Advisory, Dependency, Ecosystem, MaintenanceHealth, Severity

ECOSYSTEM_TO_OSV: Dict[Ecosystem, str] = {
    Ecosystem.NPM: "npm",
    Ecosystem.PYPI: "PyPI",
    Ecosystem.MAVEN: "Maven",
    Ecosystem.CARGO: "crates.io",
    Ecosystem.GO: "Go",
}


# --------------------------------------------------------------------------- #
# OSV.dev
# --------------------------------------------------------------------------- #
def query_osv(dependencies: List[Dependency]) -> Tuple[Dict[str, List[Advisory]], List[str]]:
    """Batch-query OSV.dev for advisories. Returns mapping purl -> advisories."""
    results: Dict[str, List[Advisory]] = {}
    limitations: List[str] = []
    batch = [d for d in dependencies if d.ecosystem in ECOSYSTEM_TO_OSV]
    for dep in batch:
        payload = {
            "package": {
                "name": _osv_name(dep),
                "ecosystem": ECOSYSTEM_TO_OSV[dep.ecosystem],
            },
            "version": dep.version,
        }
        try:
            data = http.post_json("https://api.osv.dev/v1/query", payload)
        except http.FetchError as e:
            limitations.append("OSV query failed for %s: %s" % (dep.name, e))
            results[dep.purl_or_build] = []
            continue
        advisories: List[Advisory] = []
        for vuln in (data or {}).get("vulns", []) or []:
            advisories.append(_parse_osv_vuln(vuln))
        results[dep.purl_or_build] = advisories
    return results, limitations


def _osv_name(dep: Dependency) -> str:
    if dep.ecosystem is Ecosystem.MAVEN and ":" in dep.name:
        return dep.name  # OSV expects "group:artifact"
    return dep.name


def _parse_osv_vuln(v: Dict) -> Advisory:
    sev = Severity.NONE
    cvss3 = None
    cvss4 = None
    for s in v.get("severity", []) or []:
        if s.get("type") == "CVSS_V3":
            cvss3 = _cvss_from_vector(s.get("score", ""))
            sev = Severity.from_cvss(cvss3 or 0)
        elif s.get("type") == "CVSS_V4":
            cvss4 = _cvss_from_vector(s.get("score", ""))
            sev = Severity.from_cvss(cvss4 or 0)
    database_specific = v.get("database_specific", {}) or {}
    if "severity" in database_specific and sev is Severity.NONE:
        sev = _severity_from_str(database_specific["severity"])
    fixed = []
    for affected in v.get("affected", []) or []:
        for r in affected.get("ranges", []) or []:
            for ev in r.get("events", []) or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return Advisory(
        id=v.get("id", ""),
        source="OSV",
        summary=v.get("summary", v.get("details", "")[:200] if v.get("details") else ""),
        severity=sev,
        cvss_v3=cvss3,
        cvss_v4=cvss4,
        cwe=list({c for c in (v.get("cwe_ids") or [])}),
        fixed_versions=sorted(set(fixed)),
        published=(v.get("published") or "")[:10] or None,
        modified=(v.get("modified") or "")[:10] or None,
        url="https://osv.dev/%s" % v.get("id", "") if v.get("id") else None,
        withdrawn=bool(v.get("withdrawn")),
        aliases=list(v.get("aliases", []) or []),
    )


# --------------------------------------------------------------------------- #
# GitHub Advisory Database (REST)
# --------------------------------------------------------------------------- #
def query_ghsa(dependencies: List[Dependency]) -> Tuple[Dict[str, List[Advisory]], List[str]]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {"Authorization": "Bearer %s" % token} if token else None
    results: Dict[str, List[Advisory]] = {}
    limitations: List[str] = []
    eco_map = {Ecosystem.NPM: "npm", Ecosystem.PYPI: "pip", Ecosystem.MAVEN: "maven",
               Ecosystem.CARGO: "rust", Ecosystem.GO: "go"}
    for dep in dependencies:
        if dep.ecosystem not in eco_map:
            continue
        url = ("https://api.github.com/advisories?ecosystem=%s&package=%s&per_page=100"
               % (eco_map[dep.ecosystem], _url_quote(dep.name)))
        try:
            data = http.get_json(url, headers=headers)
        except http.FetchError as e:
            limitations.append("GHSA query failed for %s: %s" % (dep.name, e))
            results[dep.purl_or_build] = []
            continue
        advisories: List[Advisory] = []
        for adv in data or []:
            advisories.append(_parse_ghsa(adv))
        results[dep.purl_or_build] = advisories
    return results, limitations


def _parse_ghsa(a: Dict) -> Advisory:
    sev = _severity_from_str(a.get("severity", ""))
    cvss = None
    cvss_obj = a.get("cvss") or {}
    if cvss_obj.get("score"):
        cvss = float(cvss_obj["score"])
        sev = Severity.from_cvss(cvss)
    return Advisory(
        id=a.get("ghsa_id", ""),
        source="GHSA",
        summary=a.get("summary", ""),
        severity=sev,
        cvss_v3=cvss,
        cwe=list(a.get("cwe_ids") or []),
        fixed_versions=[v.get("vulnerable_version_range", "")
                        for v in (a.get("vulnerabilities") or [])],
        published=(a.get("published_at") or "")[:10] or None,
        modified=(a.get("updated_at") or "")[:10] or None,
        url="https://github.com/advisories/%s" % a.get("ghsa_id", "") if a.get("ghsa_id") else None,
        aliases=list(a.get("cve_id") and [a.get("cve_id")] or []),
        withdrawn=bool(a.get("withdrawn_at")),
    )


# --------------------------------------------------------------------------- #
# NVD
# --------------------------------------------------------------------------- #
def query_nvd(dependencies: List[Dependency]) -> Tuple[Dict[str, List[Advisory]], List[str]]:
    """NVD lookup by CPE / keyword. Returns mapping purl -> advisories."""
    api_key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else None
    results: Dict[str, List[Advisory]] = {}
    limitations: List[str] = []
    for dep in dependencies:
        if not dep.cpe:
            continue
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=%s" % _url_quote(dep.cpe)
        try:
            data = http.get_json(url, headers=headers)
        except http.FetchError as e:
            limitations.append("NVD query failed for %s: %s" % (dep.name, e))
            results[dep.purl_or_build] = []
            continue
        advisories = [_parse_nvd_cve(c) for c in (data or {}).get("vulnerabilities", []) or []]
        results[dep.purl_or_build] = advisories
    return results, limitations


def _parse_nvd_cve(item: Dict) -> Advisory:
    cve = item.get("cve", {})
    cvss3 = None
    cvss4 = None
    sev = Severity.NONE
    metrics = cve.get("metrics", {}) or {}
    if "cvssMetricV31" in metrics:
        m = metrics["cvssMetricV31"][0].get("cvssData", {})
        cvss3 = float(m.get("baseScore", 0) or 0)
        sev = Severity.from_cvss(cvss3)
    if "cvssMetricV40" in metrics:
        m = metrics["cvssMetricV40"][0].get("cvssData", {})
        cvss4 = float(m.get("baseScore", 0) or 0)
        sev = Severity.from_cvss(cvss4)
    descriptions = cve.get("descriptions", []) or []
    summary = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
    return Advisory(
        id=cve.get("id", ""),
        source="NVD",
        summary=summary[:300],
        severity=sev,
        cvss_v3=cvss3,
        cvss_v4=cvss4,
        cwe=[w.get("value") for w in (cve.get("weaknesses") or [{}])[0].get("description", [])],
        published=(cve.get("published") or "")[:10] or None,
        modified=(cve.get("lastModified") or "")[:10] or None,
        url="https://nvd.nist.gov/vuln/detail/%s" % cve.get("id", "") if cve.get("id") else None,
        aliases=[r.get("url") for r in cve.get("references", []) or []][:3],
    )


# --------------------------------------------------------------------------- #
# OpenSSF Scorecard
# --------------------------------------------------------------------------- #
def query_scorecard(dependencies: List[Dependency]) -> Tuple[Dict[str, MaintenanceHealth], List[str]]:
    """Query OpenSSF Scorecard by repository URL. Returns purl -> MaintenanceHealth."""
    results: Dict[str, MaintenanceHealth] = {}
    limitations: List[str] = []
    for dep in dependencies:
        repo = _repo_for_scorecard(dep)
        if not repo:
            continue
        url = "https://api.securityscorecards.dev/v1/score?uri=%s" % _url_quote(repo)
        try:
            data = http.get_json(url)
        except http.FetchError as e:
            limitations.append("Scorecard query failed for %s: %s" % (dep.name, e))
            continue
        checks = {c["name"]: c for c in (data or {}).get("checks", []) or []}
        results[dep.purl_or_build] = MaintenanceHealth(
            scorecard_score=float(data.get("score", 0) or 0),
            archived=checks.get("Maintained", {}).get("score", 10) <= 1,
            best_practices_badge=None,
        )
    return results, limitations


def _repo_for_scorecard(dep: Dependency) -> Optional[str]:
    if dep.repository_url:
        return dep.repository_url
    # heuristic: npm packages expose repo in registry; left for enrichment client
    return None


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _url_quote(s: str) -> str:
    import urllib.parse
    return urllib.parse.quote(s or "", safe="")


def _severity_from_str(s: str) -> Severity:
    s = (s or "").upper()
    return {
        "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW, "NONE": Severity.NONE,
    }.get(s, Severity.NONE)


_CVSS_BASE_RE = re.compile(r"CVSS:3.[01]/AV:[^/]+/AC:[^/]+/PR:[^/]+/UI:[^/]+/S:[^/]+/C:[^/]+/I:[^/]+/A:[^/]+")


def _cvss_from_vector(vector: str) -> Optional[float]:
    """Approximate CVSS base score from a vector string when no numeric score
    is provided by the feed. Uses the standard CVSS v3.1 base-score equation."""
    if not vector:
        return None
    try:
        return float(vector)  # some feeds return the numeric score here
    except (TypeError, ValueError):
        pass
    if not vector.startswith("CVSS:"):
        return None
    # Map metrics
    metric = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metric[k] = v
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metric.get("AV"), 0.85)
    ac = {"L": 0.77, "H": 0.44}.get(metric.get("AC"), 0.77)
    pr = {"N": 0.85, "L": 0.62, "H": 0.27} if metric.get("S") == "U" else \
         {"N": 0.85, "L": 0.68, "H": 0.5}
    pr = pr.get(metric.get("PR"), 0.85)
    ui = {"N": 0.85, "R": 0.62}.get(metric.get("UI"), 0.85)
    conf = {"H": 0.56, "L": 0.22, "N": 0.0}.get(metric.get("C"), 0.0)
    integ = {"H": 0.56, "L": 0.22, "N": 0.0}.get(metric.get("I"), 0.0)
    avail = {"H": 0.56, "L": 0.22, "N": 0.0}.get(metric.get("A"), 0.0)
    isc_base = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if metric.get("S") == "U":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if metric.get("S") == "U":
        base = min(impact + exploitability, 10)
    else:
        base = min(1.08 * (impact + exploitability), 10)
    # roundup to 1 decimal
    import math
    return round(base * 10) / 10.0


def merge_advisories(*sources: Dict[str, List[Advisory]]) -> Dict[str, List[Advisory]]:
    """Merge multiple advisory dicts and dedupe by advisory id + aliases."""
    merged: Dict[str, List[Advisory]] = {}
    seen_ids: Dict[str, set] = {}
    for source in sources:
        for purl, advs in source.items():
            bucket = merged.setdefault(purl, [])
            local_seen = seen_ids.setdefault(purl, set())
            for adv in advs:
                keys = [adv.id] + [a for a in adv.aliases if a]
                if any(k in local_seen for k in keys):
                    continue
                for k in keys:
                    local_seen.add(k)
                bucket.append(adv)
    return merged


__all__ = [
    "query_osv", "query_ghsa", "query_nvd", "query_scorecard", "merge_advisories",
]
