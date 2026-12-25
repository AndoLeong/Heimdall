"""CVSS vector translator tests."""

from __future__ import annotations

from heimdall.cvss import translate_cvss


def test_cvss_31_remote_unauthenticated() -> None:
    angle = translate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert angle.entry_point == "Remote over network"
    assert "unauthenticated" in angle.preconditions
    assert "no user interaction" in angle.preconditions
    assert "low attack complexity" in angle.preconditions
    assert "Confidentiality/data leak" in angle.impact
    assert "Integrity/tampering or code execution" in angle.impact
    assert "Availability/DoS" in angle.impact
    assert angle.version == "3.1"


def test_cvss_31_local_admin_user_interaction() -> None:
    angle = translate_cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N")
    assert angle.entry_point == "Local access"
    assert "authenticated/admin" in angle.preconditions
    assert "user interaction required" in angle.preconditions
    assert "high attack complexity" in angle.preconditions
    assert "scope changed" in angle.preconditions
    assert angle.impact == "Confidentiality/data leak"


def test_cvss_40_metrics() -> None:
    angle = translate_cvss("CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N")
    assert angle.version == "4.0"
    assert angle.entry_point == "Adjacent network"
    assert "authenticated" in angle.preconditions
    assert "active user interaction required" in angle.preconditions
    assert "specific attack requirements" in angle.preconditions
    assert "Confidentiality/data leak" in angle.impact
    assert "Integrity/tampering or code execution" in angle.impact


def test_missing_vector() -> None:
    angle = translate_cvss(None)
    assert "Unknown" in angle.entry_point
