"""Scan and SBOM-rescan orchestration."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from heimdall.archives import ExtractLimits, extract_nested, map_extracted_path
from heimdall.config import RescanConfig, ScanConfig
from heimdall.cvss import translate_cvss
from heimdall.cwe import exploitability_for
from heimdall.difficulty import classify_fix_difficulty, fix_hint_for
from heimdall.discovery import discover
from heimdall.downloads import extract_from_file, fetch_download
from heimdall.enrich import Fetcher, enrich_findings
from heimdall.errors import DownloadSafetyError
from heimdall.fixes import annotate_findings, build_proposals
from heimdall.jsonutil import dump_file, load_file
from heimdall.manifests import build_index
from heimdall.models import DependencyRelation, DependencyScope, Finding, finding_sort_key
from heimdall.reports import summarize, write_reports
from heimdall.trivy import (
    Runner,
    ensure_db,
    generate_cyclonedx,
    parse_trivy_results,
    scan_filesystem,
    scan_image_ref,
    scan_image_tar,
    scan_sbom_file,
)


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _rewrite_under(root: Path, prefix: str | None = None) -> Callable[[str], str]:
    resolved = root.resolve()

    def rewrite(target: str) -> str:
        raw = target.replace("\\", "/")
        path = Path(target)
        try:
            if path.is_absolute():
                relative = path.resolve().relative_to(resolved).as_posix()
            else:
                relative = raw
        except ValueError:
            relative = raw
        if prefix:
            if relative in {"", "."}:
                return prefix
            return f"{prefix}!/{relative}"
        return relative

    return rewrite


def _finalize_finding(
    finding: Finding,
    *,
    index_relation: DependencyRelation | None = None,
    index_scope: DependencyScope | None = None,
    exposed_ports: list[int] | None = None,
) -> Finding:
    if index_relation:
        finding.dependency_relation = index_relation
    if index_scope:
        finding.dependency_scope = index_scope
    finding.attack_angle = translate_cvss(finding.cvss_vector)
    finding.exploitability = exploitability_for(finding.cwe_ids, finding.description)
    finding.fix_difficulty = classify_fix_difficulty(finding)
    finding.fix_hint = fix_hint_for(finding)
    if exposed_ports:
        finding.exposed_ports = list(exposed_ports)
    return finding


def _download_finding(hit_path: str, hit: Any, ports: list[int]) -> Finding:
    finding = Finding(
        finding_id=f"download|{hit.source_path}|{hit.line_number}|{hit.url}",
        kind="download",
        title=f"External download via {hit.tool}",
        severity="MEDIUM" if not hit.checksum_present or not hit.version_pinned else "LOW",
        source_path=hit.source_path,
        description=(
            f"{hit.tool} fetches {hit.url}. Redirects: "
            f"{'yes' if hit.follows_redirects else 'no'}. "
            f"Version pinned: {'yes' if hit.version_pinned else 'no'}. "
            f"Checksum verification: {'yes' if hit.checksum_present else 'no'}."
        ),
        download_url=hit.url,
        follows_redirects=hit.follows_redirects,
        version_pinned=hit.version_pinned,
        checksum_present=hit.checksum_present,
        exposed_ports=list(ports),
        extra={"line_number": hit.line_number, "snippet": hit.snippet, "tool": hit.tool},
    )
    return _finalize_finding(finding, exposed_ports=ports)


def _safety_finding(message: str) -> Finding:
    finding = Finding(
        finding_id="archive-safety|" + hashlib.sha256(message.encode("utf-8")).hexdigest()[:16],
        kind="archive-safety",
        title="Archive safety guard",
        severity="HIGH",
        source_path=message.split(":", 1)[0],
        description=message,
        unfixed=False,
    )
    return _finalize_finding(finding)


def _nested_rewriter(archive_root: Path, prefix: str) -> Callable[[str], str]:
    def rewrite(target: str) -> str:
        path = Path(target)
        try:
            if path.is_absolute():
                return map_extracted_path(prefix, archive_root, path)
            return f"{prefix}!/{target.replace(chr(92), '/')}"
        except ValueError:
            return f"{prefix}!/{target}"

    return rewrite


def _download_rewriter(prefix: str) -> Callable[[str], str]:
    def rewrite(target: str) -> str:
        return f"{prefix} ({target})"

    return rewrite


def _image_rewriter(image: str) -> Callable[[str], str]:
    def rewrite(target: str) -> str:
        return f"image:{image}:{target}"

    return rewrite


def _drop_archive_container_dupes(
    findings: list[Finding], archive_paths: set[str]
) -> list[Finding]:
    nested_prefixes = {
        finding.source_path.split("!/", 1)[0] for finding in findings if "!/" in finding.source_path
    }
    kept: list[Finding] = []
    for finding in findings:
        if finding.source_path in archive_paths and finding.source_path in nested_prefixes:
            continue
        kept.append(finding)
    return kept


def _merge_sboms(
    primary: dict[str, Any], extras: list[tuple[str, dict[str, Any]]]
) -> dict[str, Any]:
    merged = dict(primary)
    components = list(merged.get("components") or [])
    dependencies = list(merged.get("dependencies") or [])
    properties = list(merged.get("properties") or [])
    for prefix, sbom in extras:
        for component in sbom.get("components") or []:
            if not isinstance(component, dict):
                continue
            cloned = dict(component)
            bom_ref = str(cloned.get("bom-ref") or cloned.get("name") or "component")
            cloned["bom-ref"] = f"{prefix}:{bom_ref}"
            props = list(cloned.get("properties") or [])
            props.append({"name": "heimdall:nestedPath", "value": prefix})
            cloned["properties"] = props
            components.append(cloned)
        for dep in sbom.get("dependencies") or []:
            if isinstance(dep, dict):
                dependencies.append(dep)
        properties.append({"name": "heimdall:mergedArchive", "value": prefix})
    merged["components"] = components
    if dependencies:
        merged["dependencies"] = dependencies
    if properties:
        merged["properties"] = properties
    return merged


def run_scan(
    config: ScanConfig,
    *,
    runner: Runner | None = None,
    fetcher: Fetcher | None = None,
) -> dict[str, Any]:
    config.validate()
    config.out.mkdir(parents=True, exist_ok=True)
    config.cache.mkdir(parents=True, exist_ok=True)
    generated_at = config.generated_at or utc_now()

    discovery = discover(config.src)
    index = build_index(config.src, discovery.manifests)
    ensure_db(
        config.cache,
        offline=config.offline,
        skip_db_update=config.skip_db_update or config.offline,
        runner=runner,
    )

    findings: list[Finding] = []
    work = Path(tempfile.mkdtemp(prefix="heimdall-", dir=str(config.cache)))
    try:
        limits = ExtractLimits(
            max_depth=config.max_archive_depth,
            max_bytes=config.max_extracted_bytes,
            max_files=config.max_extracted_files,
        )
        extracted = extract_nested(config.src, work / "archives", discovery.archives, limits)
        for event in extracted.safety_events:
            findings.append(_safety_finding(event))

        fs_payload = scan_filesystem(config.src, config.cache, runner=runner)
        for finding in parse_trivy_results(fs_payload, path_rewriter=_rewrite_under(config.src)):
            if finding.package_name:
                finding.dependency_relation = index.relation_for(
                    finding.package_name, finding.source_path
                )
                finding.dependency_scope = index.scope_for(
                    finding.package_name, finding.source_path
                )
            findings.append(_finalize_finding(finding, exposed_ports=discovery.exposed_ports))

        extra_sboms: list[tuple[str, dict[str, Any]]] = []
        for archive in extracted.archives:
            if archive.is_image_tar:
                payload = scan_image_tar(archive.extract_root, config.cache, runner=runner)
                rewriter = _rewrite_under(archive.extract_root, prefix=archive.nested_prefix)
                for finding in parse_trivy_results(payload, path_rewriter=rewriter):
                    finding.extra["base_image"] = True
                    findings.append(
                        _finalize_finding(finding, exposed_ports=discovery.exposed_ports)
                    )
                continue
            payload = scan_filesystem(archive.extract_root, config.cache, runner=runner)
            rewriter = _nested_rewriter(archive.extract_root, archive.nested_prefix)
            for finding in parse_trivy_results(payload, path_rewriter=rewriter):
                findings.append(_finalize_finding(finding, exposed_ports=discovery.exposed_ports))
            sbom_path = work / f"sbom-{archive.nested_prefix.replace('/', '_')}.json"
            try:
                extra = generate_cyclonedx(
                    archive.extract_root, sbom_path, config.cache, runner=runner
                )
                extra_sboms.append((archive.nested_prefix, extra))
            except Exception:
                # Nested SBOM merge is best-effort; filesystem findings still count.
                pass

        download_hits = []
        for display in [*discovery.dockerfiles, *discovery.scripts]:
            download_hits.extend(extract_from_file(config.src / display, display))
        download_hits.sort(key=lambda h: (h.source_path, h.line_number, h.url))
        for hit in download_hits:
            findings.append(_download_finding(hit.source_path, hit, discovery.exposed_ports))

        fetched_meta: list[dict[str, Any]] = []
        if config.fetch_downloads:
            scratch = work / "downloads"
            for hit in download_hits:
                try:
                    fetched = fetch_download(
                        hit,
                        scratch,
                        max_bytes=config.max_download_bytes,
                        max_redirects=config.max_redirects,
                        timeout_sec=config.download_timeout_sec,
                    )
                except DownloadSafetyError as exc:
                    findings.append(_safety_finding(f"{hit.source_path}: download blocked ({exc})"))
                    continue
                fetched_meta.append(
                    {
                        "url": hit.url,
                        "final_url": fetched.final_url,
                        "sha256": fetched.sha256,
                        "bytes": fetched.bytes_written,
                    }
                )
                payload = scan_filesystem(fetched.dest_path.parent, config.cache, runner=runner)
                prefix = f"{hit.source_path} -> {hit.url}"
                for finding in parse_trivy_results(
                    payload, path_rewriter=_download_rewriter(prefix)
                ):
                    findings.append(_finalize_finding(finding))

        images = list(config.images)
        if config.pull_base_images:
            for image in discovery.base_images:
                if image not in images:
                    images.append(image)
        for image in images:
            payload = scan_image_ref(image, config.cache, runner=runner)
            for finding in parse_trivy_results(payload, path_rewriter=_image_rewriter(image)):
                finding.extra["base_image"] = True
                finding.extra["os_package"] = finding.target_class == "os-pkgs"
                findings.append(_finalize_finding(finding, exposed_ports=discovery.exposed_ports))

        sbom_path = config.out / "sbom.cdx.json"
        primary = generate_cyclonedx(config.src, sbom_path, config.cache, runner=runner)
        merged = _merge_sboms(primary, extra_sboms)
        dump_file(sbom_path, merged)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    findings = _drop_archive_container_dupes(findings, set(discovery.archive_displays))
    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.finding_id, finding)
    findings = sorted(unique.values(), key=finding_sort_key)

    enrichment = enrich_findings(findings, config.cache, offline=config.offline, fetcher=fetcher)
    proposals = build_proposals(config.src, findings)
    annotate_findings(findings, proposals)
    discovery_meta: dict[str, object] = {
        "ecosystems": discovery.ecosystems,
        "manifests": discovery.manifests,
        "dockerfiles": discovery.dockerfiles,
        "archives": discovery.archive_displays,
        "exposed_ports": discovery.exposed_ports,
    }
    summary = summarize(findings, discovery_meta)
    extras: dict[str, object] = {
        "source": str(config.src),
        "discovery": discovery_meta,
        "base_images": discovery.base_images,
        "fetched_downloads": fetched_meta if config.fetch_downloads else [],
        "flags": {
            "fetch_downloads": config.fetch_downloads,
            "pull_base_images": config.pull_base_images,
            "images": list(config.images),
            "offline": config.offline,
        },
    }
    write_reports(
        config.out,
        findings=findings,
        summary=summary,
        enrichment=enrichment,
        generated_at=generated_at,
        scan_mode="folder",
        extras=extras,
        proposals=proposals,
    )
    return {"summary": summary.to_dict(), "finding_count": len(findings)}


def run_rescan(
    config: RescanConfig,
    *,
    runner: Runner | None = None,
    fetcher: Fetcher | None = None,
) -> dict[str, Any]:
    config.validate()
    config.out.mkdir(parents=True, exist_ok=True)
    config.cache.mkdir(parents=True, exist_ok=True)
    generated_at = config.generated_at or utc_now()
    ensure_db(
        config.cache,
        offline=config.offline,
        skip_db_update=config.skip_db_update or config.offline,
        runner=runner,
    )
    payload = scan_sbom_file(config.sbom, config.cache, runner=runner)
    findings = [_finalize_finding(finding) for finding in parse_trivy_results(payload)]
    findings = sorted(findings, key=finding_sort_key)
    enrichment = enrich_findings(findings, config.cache, offline=config.offline, fetcher=fetcher)
    proposals = build_proposals(None, findings)
    annotate_findings(findings, proposals)
    sbom = load_file(config.sbom)
    ecosystems: list[str] = []
    if isinstance(sbom, dict):
        components = sbom.get("components") or []
        types = sorted(
            {str(c.get("type")) for c in components if isinstance(c, dict) and c.get("type")}
        )
        ecosystems = types
    discovery_meta: dict[str, object] = {
        "ecosystems": ecosystems,
        "manifests": [config.sbom.name],
        "dockerfiles": [],
        "archives": [],
        "exposed_ports": [],
    }
    summary = summarize(findings, discovery_meta)
    dest_sbom = config.out / "sbom.cdx.json"
    if config.sbom.resolve() != dest_sbom.resolve():
        shutil.copy2(config.sbom, dest_sbom)
    extras: dict[str, object] = {
        "source": str(config.sbom),
        "discovery": discovery_meta,
        "flags": {"offline": config.offline, "rescan_sbom": True},
    }
    write_reports(
        config.out,
        findings=findings,
        summary=summary,
        enrichment=enrichment,
        generated_at=generated_at,
        scan_mode="rescan-sbom",
        extras=extras,
        proposals=proposals,
    )
    return {"summary": summary.to_dict(), "finding_count": len(findings)}
