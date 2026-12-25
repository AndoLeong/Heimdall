"""Fix difficulty classifier tests."""

from __future__ import annotations

from heimdall.difficulty import classify_fix_difficulty, is_major_bump
from heimdall.models import Finding


def _finding(**kwargs: object) -> Finding:
    base = dict(
        finding_id="x",
        kind="vulnerability",
        title="t",
        severity="HIGH",
        source_path="pom.xml",
        description="d",
        package_name="lib",
        installed_version="1.2.3",
        fixed_version="1.2.4",
        dependency_relation="direct",
        unfixed=False,
    )
    base.update(kwargs)
    return Finding(**base)  # type: ignore[arg-type]


def test_major_bump_detection() -> None:
    assert is_major_bump("2.17.1", "3.0.0") is True
    assert is_major_bump("1.2.3", "1.2.9") is False


def test_direct_patch_is_low() -> None:
    assert classify_fix_difficulty(_finding()) == "Low"


def test_transitive_is_medium() -> None:
    assert classify_fix_difficulty(_finding(dependency_relation="transitive")) == "Medium"


def test_major_bump_is_high() -> None:
    finding = _finding(installed_version="2.14.1", fixed_version="3.0.0")
    assert classify_fix_difficulty(finding) == "High"


def test_unfixed_is_high() -> None:
    finding = _finding(fixed_version=None, unfixed=True)
    assert classify_fix_difficulty(finding) == "High"


def test_base_image_tag_bump_is_low() -> None:
    finding = _finding(extra={"base_image": True, "os_package": True})
    assert classify_fix_difficulty(finding) == "Low"


def test_os_package_rebuild_is_medium() -> None:
    finding = _finding(extra={"os_package": True})
    assert classify_fix_difficulty(finding) == "Medium"


def test_misconfiguration_is_low() -> None:
    finding = _finding(kind="misconfiguration", fixed_version=None, unfixed=False)
    assert classify_fix_difficulty(finding) == "Low"
