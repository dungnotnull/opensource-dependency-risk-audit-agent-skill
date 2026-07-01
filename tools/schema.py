# -*- coding: utf-8 -*-
"""Typed data structures shared across the audit pipeline.

Every value that crosses a sub-skill boundary is represented by one of the
dataclasses declared here, so the harness can serialise to JSON, validate with
:mod:`gates`, and emit a deterministic artifact regardless of the source
ecosystem. The schemas mirror the named frameworks referenced in
``skills/main.md``:

* CycloneDX / SPDX SBOM fields (``Dependency``).
* CVSS v3.1/v4.0 + CVE/GHSA advisory mapping (``Advisory``).
* OpenSSF Scorecard dimensions (``MaintenanceHealth``).
* SPDX license identifiers + copyleft matrix (``LicenseInfo``).
* NIST SSDF + semantic-versioning freshness / libyear (``ScoringDimensions``).
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import enum
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Ecosystem(str, enum.Enum):
    NPM = "npm"
    PYPI = "pypi"
    MAVEN = "maven"
    CARGO = "cargo"
    GO = "go"
    UNKNOWN = "unknown"


class Severity(str, enum.Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.NONE


class ProjectGrade(str, enum.Enum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"

    @classmethod
    def from_score(cls, score: float) -> "ProjectGrade":
        if score >= 90:
            return cls.A
        if score >= 80:
            return cls.B
        if score >= 70:
            return cls.C
        if score >= 60:
            return cls.D
        return cls.F


class LicenseFamily(str, enum.Enum):
    PERMISSIVE = "permissive"
    WEAK_COPYLEFT = "weak-copyleft"
    STRONG_COPYLEFT = "strong-copyleft"
    NETWORK_COPYLEFT = "network-copyleft"
    PROPRIETARY = "proprietary"
    PUBLIC_DOMAIN = "public-domain"
    UNKNOWN = "unknown"


class RemediationAction(str, enum.Enum):
    UPGRADE = "upgrade"
    REPLACE = "replace"
    PIN = "pin"
    REMOVE = "remove"
    ACCEPT = "accept"
    ADD_EXCEPTION = "add-exception"


@dataclass
class LicenseInfo:
    """SPDX-aligned license metadata for a dependency."""
    spdx_id: str
    family: LicenseFamily
    source_url: Optional[str] = None
    is_osi_approved: bool = False
    is_fsf_libre: bool = False
    deprecated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Advisory:
    """A single security advisory (CVE/GHSA/OSV record)."""
    id: str
    source: str  # "OSV" | "GHSA" | "NVD"
    summary: str
    severity: Severity
    cvss_v3: Optional[float] = None
    cvss_v4: Optional[float] = None
    cwe: List[str] = field(default_factory=list)
    fixed_versions: List[str] = field(default_factory=list)
    published: Optional[str] = None
    modified: Optional[str] = None
    url: Optional[str] = None
    withdrawn: bool = False
    aliases: List[str] = field(default_factory=list)

    @property
    def effective_cvss(self) -> float:
        for v in (self.cvss_v4, self.cvss_v3):
            if v is not None:
                return float(v)
        return 0.0

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class MaintenanceHealth:
    """OpenSSF Scorecard-derived maintenance health signals."""
    scorecard_score: Optional[float] = None  # 0-10
    last_commit_days: Optional[int] = None
    open_issue_ratio: Optional[float] = None
    release_frequency_days: Optional[int] = None
    archived: bool = False
    is_fork: bool = False
    best_practices_badge: Optional[str] = None  # gold|silver|passing|in_progress

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Dependency:
    """A single direct or transitive dependency in the SBOM.

    Mirrors the CycloneDX ``component`` object plus scoring extensions.
    """
    name: str
    ecosystem: Ecosystem
    version: str
    is_direct: bool = True
    dependency_chain: List[str] = field(default_factory=list)
    license: Optional[LicenseInfo] = None
    advisories: List[Advisory] = field(default_factory=list)
    maintenance: Optional[MaintenanceHealth] = None
    homepage_url: Optional[str] = None
    repository_url: Optional[str] = None
    registry_url: Optional[str] = None
    purl: Optional[str] = None  # Package URL spec
    cpe: Optional[str] = None
    evidence: List[str] = field(default_factory=list)

    @property
    def purl_or_build(self) -> str:
        if self.purl:
            return self.purl
        return "pkg:%s/%s@%s" % (self.ecosystem.value, self.name, self.version)

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["ecosystem"] = self.ecosystem.value
        if self.license:
            d["license"] = self.license.to_dict()
        d["advisories"] = [a.to_dict() for a in self.advisories]
        if self.maintenance:
            d["maintenance"] = self.maintenance.to_dict()
        return d


@dataclass
class ScoringDimensions:
    """Per-dependency multi-dimensional scores (0-100, higher is better)."""
    cve_score: float = 100.0
    maintenance_score: float = 100.0
    license_score: float = 100.0
    freshness_score: float = 100.0
    framework: str = "CVSS v3.1 + OpenSSF Scorecard + SPDX + libyear"

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class DependencyScore:
    dependency: Dependency
    dimensions: ScoringDimensions
    overall: float  # 0-100, higher is better
    risk_flags: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    @property
    def grade(self) -> ProjectGrade:
        return ProjectGrade.from_score(self.overall)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dependency": self.dependency.to_dict(),
            "dimensions": self.dimensions.to_dict(),
            "overall": round(self.overall, 2),
            "grade": self.grade.value,
            "risk_flags": self.risk_flags,
            "evidence": self.evidence,
        }


@dataclass
class RoadmapItem:
    dependency_name: str
    action: RemediationAction
    rationale: str
    from_version: str
    to_version: Optional[str]
    effort: int  # 1-5 (1 trivial, 5 major refactor)
    risk_reduction: int  # 1-100 estimated points recovered on overall score
    impact_ratio: float = 0.0  # risk_reduction / effort, computed
    evidence: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.impact_ratio == 0.0 and self.effort > 0:
            self.impact_ratio = round(self.risk_reduction / self.effort, 3)

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["action"] = self.action.value
        return d


@dataclass
class GateResult:
    name: str
    passed: bool
    evidence: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class AuditReport:
    """Final synthesised deliverable."""
    project_name: str
    ecosystem: Ecosystem
    generated_at: str = field(default_factory=lambda: _dt.datetime.utcnow().isoformat() + "Z")
    dependencies: List[DependencyScore] = field(default_factory=list)
    project_overall: float = 100.0
    project_grade: ProjectGrade = ProjectGrade.A
    roadmap: List[RoadmapItem] = field(default_factory=list)
    gates: List[GateResult] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    executive_summary: str = ""
    assumptions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_name": self.project_name,
            "ecosystem": self.ecosystem.value,
            "generated_at": self.generated_at,
            "project_overall": round(self.project_overall, 2),
            "project_grade": self.project_grade.value,
            "executive_summary": self.executive_summary,
            "assumptions": self.assumptions,
            "dependencies": [d.to_dict() for d in self.dependencies],
            "roadmap": [r.to_dict() for r in self.roadmap],
            "gates": [g.to_dict() for g in self.gates],
            "sources": self.sources,
            "limitations": self.limitations,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        from .report import render_markdown  # local import to avoid cycle
        return render_markdown(self)
