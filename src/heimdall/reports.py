"""Write findings.json, proposed fixes, report-dev.md, and report-exec.md."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from heimdall.config import HIGH_EPSS_THRESHOLD
from heimdall.fixes import ProposalBundle, write_proposed_fixes
from heimdall.jsonutil import dump_file
from heimdall.models import (
    EnrichmentMeta,
    Finding,
    ScanSummary,
    finding_sort_key,
)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def summarize(findings: list[Finding], discovery_meta: dict[str, object]) -> ScanSummary:
    vulns = [f for f in findings if f.kind == "vulnerability"]
    kev_count = sum(1 for f in vulns if f.kev)
    critical = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    unfixed = sum(1 for f in vulns if f.unfixed)
    if kev_count or critical:
        posture = "Action required"
    elif high:
        posture = "Elevated risk"
    elif findings:
        posture = "Moderate findings"
    else:
        posture = "No findings"
    ecosystems = discovery_meta.get("ecosystems")
    manifests = discovery_meta.get("manifests")
    dockerfiles = discovery_meta.get("dockerfiles")
    archives = discovery_meta.get("archives")
    ports = discovery_meta.get("exposed_ports")
    return ScanSummary(
        finding_count=len(findings),
        vulnerability_count=len(vulns),
        misconfiguration_count=sum(1 for f in findings if f.kind == "misconfiguration"),
        download_count=sum(1 for f in findings if f.kind == "download"),
        kev_count=kev_count,
        critical_count=critical,
        high_count=high,
        unfixed_count=unfixed,
        ecosystems=list(ecosystems) if isinstance(ecosystems, list) else [],
        manifests=list(manifests) if isinstance(manifests, list) else [],
        dockerfiles=list(dockerfiles) if isinstance(dockerfiles, list) else [],
        archives=list(archives) if isinstance(archives, list) else [],
        exposed_ports=list(ports) if isinstance(ports, list) else [],
        posture=posture,
    )


def write_findings_json(
    path: Path,
    *,
    findings: list[Finding],
    summary: ScanSummary,
    enrichment: EnrichmentMeta,
    generated_at: str,
    scan_mode: str,
    extras: dict[str, object],
    proposals: ProposalBundle | None = None,
) -> None:
    payload = {
        "schema": "heimdall.findings.v1",
        "generated_at": generated_at,
        "scan_mode": scan_mode,
        "summary": summary.to_dict(),
        "enrichment": enrichment.to_dict(),
        "findings": [f.to_dict() for f in sorted(findings, key=finding_sort_key)],
        **extras,
    }
    if proposals is not None:
        payload["proposals"] = {
            **proposals.counts(),
            "outputs": ["proposed-fixes.md", "proposed-fixes.patch"],
            "items": [
                {
                    "proposal_id": item.proposal_id,
                    "status": item.status,
                    "kind": item.kind,
                    "target_path": item.target_path,
                    "finding_ids": item.finding_ids,
                    "cve_ids": item.cve_ids,
                    "package_name": item.package_name,
                    "fixed_version": item.fixed_version,
                }
                for item in proposals.proposals
            ],
        }
    dump_file(path, payload)


def _group_key(finding: Finding) -> str:
    path = finding.source_path or "(unknown)"
    if "!/" in path:
        return path.split("!/", 1)[0]
    return path


def render_dev_report(
    findings: list[Finding],
    summary: ScanSummary,
    enrichment: EnrichmentMeta,
    generated_at: str,
) -> str:
    lines: list[str] = [
        "# Heimdall developer fix report",
        "",
        f"Generated: `{generated_at}`",
        f"Posture: **{summary.posture}**",
        (
            f"Findings: {summary.finding_count} "
            f"(vulnerabilities {summary.vulnerability_count}, "
            f"misconfigurations {summary.misconfiguration_count}, "
            f"downloads {summary.download_count})"
        ),
        (f"Enrichment: KEV `{enrichment.kev_status}`, EPSS `{enrichment.epss_status}`"),
        (
            "Proposed fixes: [`proposed-fixes.md`](proposed-fixes.md) · "
            "patch [`proposed-fixes.patch`](proposed-fixes.patch)"
        ),
        "",
        "Findings are grouped by manifest, archive, or Dockerfile. Direct and transitive "
        "dependencies are listed separately. Unfixed CVEs are collected at the end of each group.",
        "",
    ]
    if enrichment.notes:
        lines.append("## Enrichment notes")
        lines.append("")
        for note in enrichment.notes:
            lines.append(f"- {note}")
        lines.append("")

    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in sorted(findings, key=finding_sort_key):
        grouped[_group_key(finding)].append(finding)

    if not grouped:
        lines.append("No findings.")
        lines.append("")
        return "\n".join(lines)

    for group in sorted(grouped):
        items = grouped[group]
        lines.append(f"## `{group}`")
        lines.append("")
        downloads = [f for f in items if f.kind == "download"]
        misconfigs = [f for f in items if f.kind == "misconfiguration"]
        safety = [f for f in items if f.kind == "archive-safety"]
        vulns = [f for f in items if f.kind == "vulnerability"]
        directs = [f for f in vulns if f.dependency_relation == "direct" and not f.unfixed]
        transitives = [f for f in vulns if f.dependency_relation == "transitive" and not f.unfixed]
        unknown_fixed = [f for f in vulns if f.dependency_relation == "unknown" and not f.unfixed]
        unfixed = [f for f in vulns if f.unfixed]

        def emit_vuln_table(title: str, rows: list[Finding]) -> None:
            if not rows:
                return
            lines.append(f"### {title}")
            lines.append("")
            lines.append(
                "| Severity | CVE | Package | Installed -> Fixed | Scope | Difficulty | Hint |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for row in rows:
                installed = row.installed_version or "?"
                fixed = row.fixed_version or "unfixed"
                cve = row.cve_id or row.title
                pkg = row.package_name or "-"
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            row.severity,
                            _md_escape(cve),
                            _md_escape(pkg),
                            _md_escape(f"{installed} -> {fixed}"),
                            row.dependency_scope,
                            row.fix_difficulty,
                            _md_escape(row.fix_hint),
                        ]
                    )
                    + " |"
                )
            lines.append("")

        emit_vuln_table("Direct dependencies", directs)
        emit_vuln_table("Transitive dependencies", transitives)
        emit_vuln_table("Other packages", unknown_fixed)

        if unfixed:
            lines.append("### Unfixed CVEs")
            lines.append("")
            for row in unfixed:
                cve = row.cve_id or row.title
                pkg = row.package_name or "-"
                lines.append(
                    f"- **{row.severity}** `{cve}` in `{pkg}` "
                    f"({row.installed_version or 'unknown'}): {_md_escape(row.fix_hint)}"
                )
            lines.append("")

        if misconfigs:
            lines.append("### Misconfigurations")
            lines.append("")
            for row in misconfigs:
                lines.append(
                    f"- **{row.severity}** {_md_escape(row.title)} — {_md_escape(row.fix_hint)}"
                )
            lines.append("")

        if downloads:
            lines.append("### External downloads")
            lines.append("")
            for row in downloads:
                flags = []
                flags.append(
                    "follows redirects" if row.follows_redirects else "does not follow redirects"
                )
                flags.append("version pinned" if row.version_pinned else "version not pinned")
                flags.append(
                    "checksum present" if row.checksum_present else "no checksum verification"
                )
                lines.append(
                    f"- `{row.download_url}` ({', '.join(flags)}). {_md_escape(row.fix_hint)}"
                )
            lines.append("")

        if safety:
            lines.append("### Archive safety")
            lines.append("")
            for row in safety:
                lines.append(f"- {_md_escape(row.description)}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _is_urgent(finding: Finding) -> bool:
    if finding.kev:
        return True
    if finding.epss is not None and finding.epss >= HIGH_EPSS_THRESHOLD:
        return True
    return finding.severity in {"CRITICAL", "HIGH"}


def render_exec_report(
    findings: list[Finding],
    summary: ScanSummary,
    enrichment: EnrichmentMeta,
    generated_at: str,
) -> str:
    lines: list[str] = [
        "# Heimdall executive risk summary",
        "",
        f"Generated: `{generated_at}`",
        f"Overall posture: **{summary.posture}**",
        "",
        "## Snapshot",
        "",
        f"- Total findings: {summary.finding_count}",
        f"- Critical: {summary.critical_count}",
        f"- High: {summary.high_count}",
        f"- Known exploited (CISA KEV): {summary.kev_count}",
        f"- Unfixed CVEs: {summary.unfixed_count}",
        f"- Ecosystems: {', '.join(summary.ecosystems) or 'none detected'}",
        f"- Exposed container ports: "
        f"{', '.join(str(p) for p in summary.exposed_ports) or 'none detected'}",
        f"- Enrichment status: KEV `{enrichment.kev_status}`, EPSS `{enrichment.epss_status}`",
        "",
    ]
    if enrichment.notes:
        lines.append("Enrichment notes:")
        for note in enrichment.notes:
            lines.append(f"- {note}")
        lines.append("")

    urgent = [f for f in sorted(findings, key=finding_sort_key) if _is_urgent(f)]
    lines.append("## Top urgent items")
    lines.append("")
    if not urgent:
        lines.append("No KEV, high-EPSS, Critical, or High items.")
        lines.append("")
    else:
        lines.append(
            "| Severity | ID | Package / source | KEV | EPSS | Attack angle | Exploitability | "
            "Fix difficulty |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for finding in urgent[:25]:
            ident = finding.cve_id or finding.title
            pkg = finding.package_name or finding.source_path
            kev = "yes" if finding.kev else ("no" if finding.kev is False else "unknown")
            epss = f"{finding.epss:.4f}" if finding.epss is not None else "n/a"
            if finding.attack_angle:
                angle = (
                    f"{finding.attack_angle.entry_point}; "
                    f"{finding.attack_angle.preconditions}; "
                    f"{finding.attack_angle.impact}"
                )
            else:
                angle = "n/a"
            lines.append(
                "| "
                + " | ".join(
                    [
                        finding.severity,
                        _md_escape(ident),
                        _md_escape(pkg),
                        kev,
                        epss,
                        _md_escape(angle),
                        _md_escape(finding.exploitability or finding.description[:160]),
                        finding.fix_difficulty,
                    ]
                )
                + " |"
            )
        lines.append("")

    lines.append("## Fix difficulty overview")
    lines.append("")
    for level in ("High", "Medium", "Low"):
        count = sum(1 for f in findings if f.fix_difficulty == level)
        lines.append(f"- {level}: {count}")
    lines.append("")
    lines.append(
        "Low means a patch or minor bump on a direct dependency or a simple base-image tag bump. "
        "Medium means a transitive override or a rebuild onto updated OS packages. "
        "High means a major version bump, a base distro migration, or no upstream fix yet."
    )
    lines.append("")
    return "\n".join(lines)


def write_reports(
    out_dir: Path,
    *,
    findings: list[Finding],
    summary: ScanSummary,
    enrichment: EnrichmentMeta,
    generated_at: str,
    scan_mode: str,
    extras: dict[str, object],
    proposals: ProposalBundle | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    write_findings_json(
        out_dir / "findings.json",
        findings=findings,
        summary=summary,
        enrichment=enrichment,
        generated_at=generated_at,
        scan_mode=scan_mode,
        extras=extras,
        proposals=proposals,
    )
    if proposals is not None:
        write_proposed_fixes(out_dir, proposals, generated_at)
    (out_dir / "report-dev.md").write_text(
        render_dev_report(findings, summary, enrichment, generated_at),
        encoding="utf-8",
    )
    (out_dir / "report-exec.md").write_text(
        render_exec_report(findings, summary, enrichment, generated_at),
        encoding="utf-8",
    )
