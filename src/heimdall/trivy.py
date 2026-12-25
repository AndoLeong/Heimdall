"""Trivy invocation and JSON normalization."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from heimdall.errors import TrivyError
from heimdall.models import Finding

Runner = Callable[[list[str], dict[str, str]], subprocess.CompletedProcess[str]]


def default_runner(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def trivy_bin() -> str:
    override = os.environ.get("HEIMDALL_TRIVY")
    if override:
        return override
    found = shutil.which("trivy")
    if not found:
        raise TrivyError(
            "trivy binary not found on PATH. Run Heimdall inside the official Docker image "
            "or install Trivy and set HEIMDALL_TRIVY."
        )
    return found


def cache_dir(cache_root: Path) -> Path:
    path = cache_root / "trivy"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _base_env(cache_root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["TRIVY_CACHE_DIR"] = str(cache_dir(cache_root))
    return env


def _run_trivy(
    args: list[str],
    cache_root: Path,
    runner: Runner | None = None,
) -> str:
    cmd = [trivy_bin() if runner is None else os.environ.get("HEIMDALL_TRIVY", "trivy"), *args]
    env = _base_env(cache_root)
    execute = runner or default_runner
    completed = execute(cmd, env)
    if completed.returncode != 0:
        stderr = (completed.stderr or completed.stdout or "").strip()
        raise TrivyError(f"trivy failed ({completed.returncode}): {stderr}")
    return completed.stdout


def db_present(cache_root: Path) -> bool:
    db = cache_dir(cache_root) / "db" / "trivy.db"
    metadata = cache_dir(cache_root) / "db" / "metadata.json"
    return db.is_file() or metadata.is_file()


def ensure_db(
    cache_root: Path,
    *,
    offline: bool,
    skip_db_update: bool,
    runner: Runner | None = None,
) -> None:
    if runner is not None:
        if offline or skip_db_update:
            return
        args = [
            "--cache-dir",
            str(cache_dir(cache_root)),
            "image",
            "--download-db-only",
            "--quiet",
        ]
        _run_trivy(args, cache_root, runner=runner)
        return
    if offline or skip_db_update:
        if not db_present(cache_root):
            raise TrivyError(
                "Trivy vulnerability DB is missing and updates are disabled. "
                "Run once with network access so /cache can be populated."
            )
        return
    args = ["--cache-dir", str(cache_dir(cache_root)), "image", "--download-db-only", "--quiet"]
    try:
        _run_trivy(args, cache_root, runner=runner)
    except TrivyError:
        if db_present(cache_root):
            return
        raise


def scan_filesystem(
    target: Path,
    cache_root: Path,
    *,
    runner: Runner | None = None,
) -> dict[str, Any]:
    args = [
        "--cache-dir",
        str(cache_dir(cache_root)),
        "--quiet",
        "fs",
        "--scanners",
        "vuln,misconfig",
        "--format",
        "json",
        "--skip-db-update",
        str(target),
    ]
    stdout = _run_trivy(args, cache_root, runner=runner)
    return _parse_json(stdout)


def scan_sbom_file(
    sbom: Path,
    cache_root: Path,
    *,
    runner: Runner | None = None,
) -> dict[str, Any]:
    args = [
        "--cache-dir",
        str(cache_dir(cache_root)),
        "--quiet",
        "sbom",
        "--format",
        "json",
        "--skip-db-update",
        str(sbom),
    ]
    stdout = _run_trivy(args, cache_root, runner=runner)
    return _parse_json(stdout)


def scan_image_ref(
    image: str,
    cache_root: Path,
    *,
    runner: Runner | None = None,
) -> dict[str, Any]:
    args = [
        "--cache-dir",
        str(cache_dir(cache_root)),
        "--quiet",
        "image",
        "--format",
        "json",
        "--skip-db-update",
        image,
    ]
    stdout = _run_trivy(args, cache_root, runner=runner)
    return _parse_json(stdout)


def scan_image_tar(
    tar_path: Path,
    cache_root: Path,
    *,
    runner: Runner | None = None,
) -> dict[str, Any]:
    args = [
        "--cache-dir",
        str(cache_dir(cache_root)),
        "--quiet",
        "image",
        "--input",
        str(tar_path),
        "--format",
        "json",
        "--skip-db-update",
    ]
    stdout = _run_trivy(args, cache_root, runner=runner)
    return _parse_json(stdout)


def generate_cyclonedx(
    target: Path,
    output: Path,
    cache_root: Path,
    *,
    runner: Runner | None = None,
) -> dict[str, Any]:
    output.parent.mkdir(parents=True, exist_ok=True)
    args = [
        "--cache-dir",
        str(cache_dir(cache_root)),
        "--quiet",
        "fs",
        "--format",
        "cyclonedx",
        "--output",
        str(output),
        "--skip-db-update",
        str(target),
    ]
    _run_trivy(args, cache_root, runner=runner)
    if not output.is_file():
        raise TrivyError(f"Trivy did not write CycloneDX SBOM to {output}")
    payload = json.loads(output.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise TrivyError("CycloneDX SBOM root must be an object")
    return payload


def _parse_json(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    if not text:
        return {"Results": []}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TrivyError(f"Trivy returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise TrivyError("Trivy JSON root must be an object")
    return payload


def _cvss_from(vuln: dict[str, Any]) -> tuple[str | None, float | None]:
    cvss = vuln.get("CVSS")
    if not isinstance(cvss, dict):
        return None, None
    preferred = ("nvd", "redhat", "ghsa", "bitnami")
    sources = [cvss[name] for name in preferred if isinstance(cvss.get(name), dict)]
    sources.extend(v for v in cvss.values() if isinstance(v, dict) and v not in sources)
    for source in sources:
        vector = source.get("V3Vector") or source.get("V40Vector") or source.get("V2Vector")
        score = source.get("V3Score")
        if score is None:
            score = source.get("V40Score")
        if vector or score is not None:
            score_f = float(score) if isinstance(score, int | float) else None
            return (str(vector) if vector else None), score_f
    return None, None


def _severity(raw: Any) -> str:
    value = str(raw or "UNKNOWN").upper()
    if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return value
    return "UNKNOWN"


def parse_trivy_results(
    payload: dict[str, Any],
    *,
    path_rewriter: Callable[[str], str] | None = None,
    ecosystem_hint: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    results = payload.get("Results") or []
    if not isinstance(results, list):
        return findings
    for result in results:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        source_path = path_rewriter(target) if path_rewriter else target
        target_class = str(result.get("Class") or "") or None
        result_type = str(result.get("Type") or "") or ecosystem_hint
        os_package = target_class == "os-pkgs"
        vulns = result.get("Vulnerabilities") or []
        if isinstance(vulns, list):
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vector, score = _cvss_from(vuln)
                cwes = [str(c) for c in (vuln.get("CweIDs") or []) if c]
                pkg = str(vuln.get("PkgName") or "") or None
                installed = str(vuln.get("InstalledVersion") or "") or None
                fixed = str(vuln.get("FixedVersion") or "") or None
                cve = str(vuln.get("VulnerabilityID") or "") or None
                title = str(vuln.get("Title") or cve or "Vulnerability")
                description = str(vuln.get("Description") or title)
                refs = [str(r) for r in (vuln.get("References") or []) if r]
                finding_id = "|".join(
                    [
                        "vuln",
                        cve or title,
                        pkg or "",
                        installed or "",
                        source_path,
                    ]
                )
                findings.append(
                    Finding(
                        finding_id=finding_id,
                        kind="vulnerability",
                        title=title,
                        severity=_severity(vuln.get("Severity")),
                        source_path=source_path,
                        description=description,
                        cve_id=cve,
                        package_name=pkg,
                        installed_version=installed,
                        fixed_version=fixed,
                        ecosystem=result_type,
                        target_class=target_class,
                        cwe_ids=cwes,
                        cvss_vector=vector,
                        cvss_score=score,
                        unfixed=not bool(fixed),
                        references=refs,
                        extra={"os_package": os_package},
                    )
                )
        misconfigs = result.get("Misconfigurations") or []
        if isinstance(misconfigs, list):
            for mis in misconfigs:
                if not isinstance(mis, dict):
                    continue
                status = str(mis.get("Status") or "").upper()
                if status and status != "FAIL":
                    continue
                ident = str(mis.get("ID") or mis.get("AVDID") or "MISCONFIG")
                title = str(mis.get("Title") or ident)
                description = str(mis.get("Description") or mis.get("Message") or title)
                refs = [str(r) for r in (mis.get("References") or []) if r]
                finding_id = f"misconfig|{ident}|{source_path}|{title}"
                findings.append(
                    Finding(
                        finding_id=finding_id,
                        kind="misconfiguration",
                        title=title,
                        severity=_severity(mis.get("Severity")),
                        source_path=source_path,
                        description=description,
                        cve_id=None,
                        ecosystem=result_type or "dockerfile",
                        target_class=target_class,
                        unfixed=False,
                        references=refs,
                        extra={"misconfig_id": ident},
                    )
                )
    return findings
