"""CISA KEV and FIRST EPSS enrichment with cache and offline fallback."""

from __future__ import annotations

import csv
import gzip
import io
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from heimdall.config import DEFAULT_ENRICHMENT_TIMEOUT_SEC
from heimdall.models import EnrichmentMeta, EnrichmentStatus, Finding

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

Fetcher = Callable[[str, int], bytes]


def default_fetcher(url: str, timeout_sec: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "heimdall/1.0"})
    with urllib.request.urlopen(request, timeout=timeout_sec) as response:
        data = response.read()
        if not isinstance(data, bytes):
            raise TypeError("expected bytes from enrichment download")
        return data


@dataclass
class KevCatalog:
    version: str | None
    entries: dict[str, dict[str, str]]


@dataclass
class EpssTable:
    score_date: str | None
    scores: dict[str, tuple[float, float]]


def _enrich_dir(cache_root: Path) -> Path:
    path = cache_root / "enrichment"
    path.mkdir(parents=True, exist_ok=True)
    return path


def parse_kev(payload: dict[str, Any]) -> KevCatalog:
    entries: dict[str, dict[str, str]] = {}
    vulns = payload.get("vulnerabilities") or []
    if isinstance(vulns, list):
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cveID") or "").upper()
            if not cve:
                continue
            entries[cve] = {
                "dateAdded": str(item.get("dateAdded") or ""),
                "requiredAction": str(item.get("requiredAction") or ""),
                "vendorProject": str(item.get("vendorProject") or ""),
                "product": str(item.get("product") or ""),
            }
    version = payload.get("catalogVersion")
    return KevCatalog(version=str(version) if version else None, entries=entries)


def parse_epss_csv(text: str) -> EpssTable:
    score_date: str | None = None
    scores: dict[str, tuple[float, float]] = {}
    lines = text.splitlines()
    body_lines: list[str] = []
    for line in lines:
        if line.startswith("#"):
            if "score_date:" in line:
                score_date = line.split("score_date:", 1)[1].split("T", 1)[0].strip()
            continue
        body_lines.append(line)
    reader = csv.DictReader(io.StringIO("\n".join(body_lines)))
    for row in reader:
        cve = str(row.get("cve") or "").upper()
        if not cve:
            continue
        try:
            epss = float(row.get("epss") or 0.0)
            percentile = float(row.get("percentile") or 0.0)
        except ValueError:
            continue
        scores[cve] = (epss, percentile)
    return EpssTable(score_date=score_date, scores=scores)


def _load_cached_kev(path: Path) -> KevCatalog | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    return parse_kev(payload)


def _load_cached_epss(path: Path) -> EpssTable | None:
    if not path.is_file():
        return None
    try:
        raw = path.read_bytes()
        text = gzip.decompress(raw).decode("utf-8") if path.suffix == ".gz" else raw.decode("utf-8")
    except OSError:
        return None
    return parse_epss_csv(text)


def load_kev(
    cache_root: Path,
    *,
    offline: bool,
    fetcher: Fetcher | None = None,
    timeout_sec: int = DEFAULT_ENRICHMENT_TIMEOUT_SEC,
) -> tuple[KevCatalog | None, EnrichmentStatus, str | None]:
    cache_path = _enrich_dir(cache_root) / "kev.json"
    cached = _load_cached_kev(cache_path)
    if offline:
        if cached:
            return cached, "offline", "KEV loaded from cache (offline mode)"
        return None, "unavailable", "KEV unavailable: offline and no cache"
    fetch = fetcher or default_fetcher
    try:
        data = fetch(KEV_URL, timeout_sec)
        cache_path.write_bytes(data)
        payload = json.loads(data.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("KEV payload is not an object")
        return parse_kev(payload), "ok", None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        if cached:
            return cached, "cached", f"KEV refresh failed ({exc}); using cache"
        return None, "unavailable", f"KEV unavailable: {exc}"


def load_epss(
    cache_root: Path,
    *,
    offline: bool,
    fetcher: Fetcher | None = None,
    timeout_sec: int = DEFAULT_ENRICHMENT_TIMEOUT_SEC,
) -> tuple[EpssTable | None, EnrichmentStatus, str | None]:
    cache_path = _enrich_dir(cache_root) / "epss_scores-current.csv.gz"
    cached = _load_cached_epss(cache_path)
    if offline:
        if cached:
            return cached, "offline", "EPSS loaded from cache (offline mode)"
        return None, "unavailable", "EPSS unavailable: offline and no cache"
    fetch = fetcher or default_fetcher
    try:
        data = fetch(EPSS_URL, timeout_sec)
        cache_path.write_bytes(data)
        text = gzip.decompress(data).decode("utf-8")
        return parse_epss_csv(text), "ok", None
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        EOFError,
        gzip.BadGzipFile,
        UnicodeDecodeError,
    ) as exc:
        if cached:
            return cached, "cached", f"EPSS refresh failed ({exc}); using cache"
        return None, "unavailable", f"EPSS unavailable: {exc}"


def enrich_findings(
    findings: list[Finding],
    cache_root: Path,
    *,
    offline: bool,
    fetcher: Fetcher | None = None,
) -> EnrichmentMeta:
    notes: list[str] = []
    kev, kev_status, kev_note = load_kev(cache_root, offline=offline, fetcher=fetcher)
    epss, epss_status, epss_note = load_epss(cache_root, offline=offline, fetcher=fetcher)
    if kev_note:
        notes.append(kev_note)
    if epss_note:
        notes.append(epss_note)

    for finding in findings:
        cve = (finding.cve_id or "").upper()
        if not cve:
            continue
        if kev is None:
            finding.kev = None
        elif cve in kev.entries:
            finding.kev = True
            finding.kev_date_added = kev.entries[cve].get("dateAdded") or None
            finding.kev_required_action = kev.entries[cve].get("requiredAction") or None
        else:
            finding.kev = False
        if epss is None:
            finding.epss = None
            finding.epss_percentile = None
        elif cve in epss.scores:
            finding.epss, finding.epss_percentile = epss.scores[cve]
        else:
            finding.epss = None
            finding.epss_percentile = None

    return EnrichmentMeta(
        kev_status=kev_status,
        epss_status=epss_status,
        kev_catalog_version=kev.version if kev else None,
        epss_score_date=epss.score_date if epss else None,
        notes=notes,
    )
