"""Rule-based fix difficulty classifier."""

from __future__ import annotations

import re

from heimdall.models import Finding, FixDifficulty

_VERSION_TOKEN = re.compile(r"\d+")


def _numeric_parts(version: str) -> list[int]:
    parts: list[int] = []
    for token in _VERSION_TOKEN.findall(version.split("+")[0].split("-")[0]):
        parts.append(int(token))
        if len(parts) >= 3:
            break
    return parts


def is_major_bump(installed: str | None, fixed: str | None) -> bool:
    if not installed or not fixed:
        return False
    left = _numeric_parts(installed)
    right = _numeric_parts(fixed)
    if not left or not right:
        return False
    return right[0] > left[0]


def classify_fix_difficulty(finding: Finding) -> FixDifficulty:
    """Rate how hard a finding is to remediate using deterministic rules."""
    extra = finding.extra
    os_package = bool(extra.get("os_package"))
    base_image = bool(extra.get("base_image"))
    distro_migration = bool(extra.get("distro_migration"))

    if finding.kind == "misconfiguration":
        return "Low"
    if finding.kind == "download":
        if finding.checksum_present and finding.version_pinned:
            return "Low"
        return "Medium"
    if finding.kind == "archive-safety":
        return "High"
    if finding.unfixed or not finding.fixed_version:
        return "High"
    if distro_migration:
        return "High"
    if is_major_bump(finding.installed_version, finding.fixed_version):
        return "High"
    if finding.dependency_relation == "transitive":
        return "Medium"
    if os_package and not base_image:
        return "Medium"
    if base_image:
        return "Low"
    if finding.dependency_relation == "direct":
        return "Low"
    return "Medium"


def fix_hint_for(finding: Finding) -> str:
    if finding.kind == "download":
        return (
            "Pin the downloaded artifact to an immutable version or digest and verify a published "
            "checksum before use."
        )
    if finding.kind == "misconfiguration":
        return "Apply the configuration change described in the finding, then re-scan."
    if finding.unfixed or not finding.fixed_version:
        return (
            "No upstream fixed version is published yet. Isolate or disable the affected component "
            "and watch the advisory for a patch."
        )
    installed = finding.installed_version or "unknown"
    fixed = finding.fixed_version
    package = finding.package_name or "the affected package"
    if finding.dependency_relation == "transitive":
        return (
            f"Override or exclude transitive dependency {package} ({installed} -> {fixed}) in the "
            "direct parent manifest or lockfile."
        )
    if finding.extra.get("base_image"):
        return f"Bump the base image tag so {package} moves from {installed} to {fixed}."
    if finding.extra.get("os_package"):
        return (
            f"Rebuild on an updated base image that ships {package} {fixed} "
            f"(currently {installed})."
        )
    if is_major_bump(finding.installed_version, finding.fixed_version):
        return (
            f"Plan a major upgrade of {package} from {installed} to {fixed}; "
            "review breaking changes."
        )
    return f"Upgrade {package} from {installed} to {fixed}."
