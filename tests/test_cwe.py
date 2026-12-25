"""CWE mapper tests."""

from __future__ import annotations

from heimdall.cwe import exploitability_for, normalize_cwe


def test_normalize_cwe() -> None:
    assert normalize_cwe("502") == "CWE-502"
    assert normalize_cwe("cwe-79") == "CWE-79"


def test_known_cwe_mechanism() -> None:
    text = exploitability_for(["CWE-502", "CWE-22"], "unused")
    assert "Deserialization of untrusted data" in text
    assert "Path traversal" in text


def test_fallback_to_advisory_summary() -> None:
    text = exploitability_for(["CWE-99999"], "Buffer issue in parser")
    assert "advisory summary: Buffer issue in parser" in text


def test_empty_fallback() -> None:
    text = exploitability_for([], "")
    assert "no advisory summary" in text
