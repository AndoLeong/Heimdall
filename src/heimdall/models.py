"""Normalized finding and report models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
FixDifficulty = Literal["Low", "Medium", "High"]
DependencyRelation = Literal["direct", "transitive", "unknown"]
DependencyScope = Literal["runtime", "development", "unknown"]
FindingKind = Literal["vulnerability", "misconfiguration", "download", "archive-safety"]
EnrichmentStatus = Literal["ok", "cached", "offline", "unavailable"]
ProposalStatus = Literal["patched", "snippet-only", "manual"]
ProposalKind = Literal[
    "direct-bump",
    "transitive-override",
    "dockerfile-hardening",
    "manual",
]

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


@dataclass(frozen=True)
class AttackAngle:
    entry_point: str
    preconditions: str
    impact: str
    vector: str | None = None
    version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    finding_id: str
    kind: FindingKind
    title: str
    severity: str
    source_path: str
    description: str
    cve_id: str | None = None
    package_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    ecosystem: str | None = None
    target_class: str | None = None
    dependency_relation: DependencyRelation = "unknown"
    dependency_scope: DependencyScope = "unknown"
    cwe_ids: list[str] = field(default_factory=list)
    cvss_vector: str | None = None
    cvss_score: float | None = None
    attack_angle: AttackAngle | None = None
    exploitability: str = ""
    kev: bool | None = None
    kev_date_added: str | None = None
    kev_required_action: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    fix_difficulty: FixDifficulty = "High"
    fix_hint: str = ""
    unfixed: bool = False
    references: list[str] = field(default_factory=list)
    exposed_ports: list[int] = field(default_factory=list)
    download_url: str | None = None
    follows_redirects: bool | None = None
    version_pinned: bool | None = None
    checksum_present: bool | None = None
    proposal_status: ProposalStatus | None = None
    proposal_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return payload


@dataclass
class EnrichmentMeta:
    kev_status: EnrichmentStatus
    epss_status: EnrichmentStatus
    kev_catalog_version: str | None = None
    epss_score_date: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanSummary:
    finding_count: int
    vulnerability_count: int
    misconfiguration_count: int
    download_count: int
    kev_count: int
    critical_count: int
    high_count: int
    unfixed_count: int
    ecosystems: list[str]
    manifests: list[str]
    dockerfiles: list[str]
    archives: list[str]
    exposed_ports: list[int]
    posture: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def finding_sort_key(finding: Finding) -> tuple[int, str, str, str, str]:
    cve = finding.cve_id or ""
    package = finding.package_name or ""
    return (
        SEVERITY_RANK.get(finding.severity.upper(), 9),
        cve,
        package,
        finding.source_path,
        finding.finding_id,
    )
