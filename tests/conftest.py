"""Shared pytest fixtures."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest


@pytest.fixture
def cache_dir(tmp_path: Path) -> Path:
    path = tmp_path / "cache"
    path.mkdir()
    return path


@pytest.fixture
def kev_payload() -> dict[str, object]:
    return {
        "catalogVersion": "2026.12.24",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j",
                "dateAdded": "2021-12-10",
                "requiredAction": "Apply updates per vendor instructions.",
            }
        ],
    }


@pytest.fixture
def epss_csv() -> str:
    return (
        "#model_version:v2026.06.15,score_date:2026-12-24T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "CVE-2021-44228,0.975,0.999\n"
        "CVE-2020-0001,0.010,0.200\n"
    )


def write_enrichment_cache(cache: Path, kev: dict[str, object], epss_csv: str) -> None:
    enrich = cache / "enrichment"
    enrich.mkdir(parents=True, exist_ok=True)
    (enrich / "kev.json").write_text(json.dumps(kev), encoding="utf-8")
    (enrich / "epss_scores-current.csv.gz").write_bytes(gzip.compress(epss_csv.encode("utf-8")))
