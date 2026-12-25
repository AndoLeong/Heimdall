"""KEV/EPSS enrichment and offline fallback tests."""

from __future__ import annotations

import gzip
from pathlib import Path

from conftest import write_enrichment_cache
from heimdall.enrich import enrich_findings, parse_epss_csv, parse_kev
from heimdall.models import Finding


def _cve(cve_id: str) -> Finding:
    return Finding(
        finding_id=cve_id,
        kind="vulnerability",
        title=cve_id,
        severity="CRITICAL",
        source_path="pom.xml",
        description="d",
        cve_id=cve_id,
        package_name="log4j-core",
        installed_version="2.14.1",
        fixed_version="2.17.1",
    )


def test_parse_kev_and_epss(kev_payload: dict[str, object], epss_csv: str) -> None:
    kev = parse_kev(kev_payload)
    assert "CVE-2021-44228" in kev.entries
    table = parse_epss_csv(epss_csv)
    assert table.scores["CVE-2021-44228"][0] == 0.975
    assert table.score_date == "2026-12-24"


def test_enrichment_from_network(
    cache_dir: Path, kev_payload: dict[str, object], epss_csv: str
) -> None:
    import json

    def fetcher(url: str, timeout_sec: int) -> bytes:
        _ = timeout_sec
        if "known_exploited" in url:
            return json.dumps(kev_payload).encode("utf-8")
        return gzip.compress(epss_csv.encode("utf-8"))

    findings = [_cve("CVE-2021-44228"), _cve("CVE-2020-0001")]
    meta = enrich_findings(findings, cache_dir, offline=False, fetcher=fetcher)
    assert meta.kev_status == "ok"
    assert meta.epss_status == "ok"
    assert findings[0].kev is True
    assert findings[0].epss == 0.975
    assert findings[1].kev is False
    assert findings[1].epss == 0.010


def test_offline_uses_cache(cache_dir: Path, kev_payload: dict[str, object], epss_csv: str) -> None:
    write_enrichment_cache(cache_dir, kev_payload, epss_csv)
    findings = [_cve("CVE-2021-44228")]
    meta = enrich_findings(findings, cache_dir, offline=True)
    assert meta.kev_status == "offline"
    assert meta.epss_status == "offline"
    assert findings[0].kev is True
    assert findings[0].epss == 0.975


def test_offline_without_cache_does_not_fail(cache_dir: Path) -> None:
    findings = [_cve("CVE-2021-44228")]
    meta = enrich_findings(findings, cache_dir, offline=True)
    assert meta.kev_status == "unavailable"
    assert meta.epss_status == "unavailable"
    assert findings[0].kev is None
    assert findings[0].epss is None
    assert meta.notes


def test_network_failure_falls_back_to_cache(
    cache_dir: Path, kev_payload: dict[str, object], epss_csv: str
) -> None:
    write_enrichment_cache(cache_dir, kev_payload, epss_csv)

    def fetcher(url: str, timeout_sec: int) -> bytes:
        _ = url, timeout_sec
        raise OSError("network down")

    findings = [_cve("CVE-2021-44228")]
    meta = enrich_findings(findings, cache_dir, offline=False, fetcher=fetcher)
    assert meta.kev_status == "cached"
    assert meta.epss_status == "cached"
    assert findings[0].kev is True
