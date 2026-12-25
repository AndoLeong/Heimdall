"""Version comparison used by proposed-fix merging."""

from __future__ import annotations

from heimdall.versions import (
    compare_versions,
    highest_required_version,
    minimum_safe_version,
    with_go_v_prefix,
)


def test_compare_numeric_and_v_prefix() -> None:
    assert compare_versions("2.19.0", "2.31.0") < 0
    assert compare_versions("v1.2.3", "1.2.3") == 0
    assert compare_versions("2.17.1", "2.14.1") > 0
    assert compare_versions("1.0.0-alpha", "1.0.0") < 0


def test_minimum_safe_picks_closest_listed_fix() -> None:
    assert minimum_safe_version("2.14.1", "2.15.0, 2.12.2, 2.3.1") == "2.15.0"
    assert minimum_safe_version("2.12.0", "2.15.0, 2.12.2, 2.3.1") == "2.12.2"


def test_highest_required_across_cves() -> None:
    chosen = highest_required_version("2.19.0", ["2.20.0", "2.31.0", "2.22.0"])
    assert chosen == "2.31.0"


def test_go_prefix() -> None:
    assert with_go_v_prefix("1.2.3") == "v1.2.3"
    assert with_go_v_prefix("v1.2.3") == "v1.2.3"
