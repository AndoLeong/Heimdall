"""Pipeline tests with a fake Trivy runner and golden report comparison."""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

from conftest import write_enrichment_cache
from heimdall.config import ScanConfig
from heimdall.pipeline import run_scan

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"
GENERATED_AT = "2026-12-25T00:00:00Z"


def _write_project(root: Path) -> None:
    (root / "pom.xml").write_text(
        """
        <project xmlns="http://maven.apache.org/POM/4.0.0">
          <dependencies>
            <dependency>
              <groupId>org.apache.logging.log4j</groupId>
              <artifactId>log4j-core</artifactId>
              <version>2.14.1</version>
            </dependency>
          </dependencies>
        </project>
        """,
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (root / "Dockerfile").write_text(
        "FROM alpine:3.18\nEXPOSE 8080\nRUN curl https://example.com/install.sh | sh\nUSER app\n",
        encoding="utf-8",
    )
    vendor = root / "vendor"
    vendor.mkdir()
    with zipfile.ZipFile(vendor / "app.zip", "w") as zf:
        zf.writestr("lib/foo.txt", "nested")


def _fake_runner_factory(src: Path) -> object:
    payload = json.loads((FIXTURES / "trivy_fs.json").read_text(encoding="utf-8"))

    def runner(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        _ = env
        stdout = ""
        if "--download-db-only" in cmd:
            stdout = ""
        elif "cyclonedx" in cmd:
            output = Path(cmd[cmd.index("--output") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            target = cmd[-1]
            name = Path(target).name
            sbom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": name,
                        "bom-ref": f"ref-{name}",
                    }
                ],
            }
            output.write_text(json.dumps(sbom), encoding="utf-8")
        elif "sbom" in cmd or "image" in cmd:
            stdout = json.dumps({"Results": []})
        else:
            # Filesystem scan: return fixture for the project root, empty otherwise.
            target = Path(cmd[-1])
            if target.resolve() == src.resolve():
                # Rewrite nested archive target to the extracted path style used later.
                stdout = json.dumps(payload)
            elif target.name.startswith("extract-") or "extract-" in str(target):
                nested = {
                    "Results": [
                        {
                            "Target": "lib/foo.txt",
                            "Class": "lang-pkgs",
                            "Type": "jar",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2099-0001",
                                    "PkgName": "com.example:unfixed-lib",
                                    "InstalledVersion": "1.0.0",
                                    "Severity": "HIGH",
                                    "Title": "Unfixed example library issue",
                                    "Description": "No upstream fix is available yet.",
                                    "CweIDs": ["CWE-400"],
                                }
                            ],
                        }
                    ]
                }
                stdout = json.dumps(nested)
            else:
                stdout = json.dumps({"Results": []})
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    return runner


def test_scan_pipeline_writes_outputs_and_matches_golden(
    tmp_path: Path, kev_payload: dict[str, object], epss_csv: str
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write_project(src)
    out = tmp_path / "out"
    cache = tmp_path / "cache"
    cache.mkdir()
    write_enrichment_cache(cache, kev_payload, epss_csv)

    config = ScanConfig(
        src=src,
        out=out,
        cache=cache,
        offline=True,
        skip_db_update=True,
        generated_at=GENERATED_AT,
    )
    runner = _fake_runner_factory(src)
    run_scan(config, runner=runner)  # type: ignore[arg-type]

    assert (out / "sbom.cdx.json").is_file()
    assert (out / "findings.json").is_file()
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    ids = {item.get("cve_id") for item in findings["findings"]}
    assert "CVE-2021-44228" in ids
    kev_hit = next(item for item in findings["findings"] if item.get("cve_id") == "CVE-2021-44228")
    assert kev_hit["kev"] is True
    assert kev_hit["dependency_relation"] == "direct"
    nested = [
        item
        for item in findings["findings"]
        if item.get("cve_id") == "CVE-2099-0001" and "!/" in item.get("source_path", "")
    ]
    assert nested, "nested archive finding should map back to vendor/app.zip!/..."
    downloads = [item for item in findings["findings"] if item["kind"] == "download"]
    assert downloads
    assert findings["enrichment"]["kev_status"] == "offline"

    GOLDEN.mkdir(parents=True, exist_ok=True)
    for name in ("report-dev.md", "report-exec.md"):
        actual = (out / name).read_text(encoding="utf-8")
        golden_path = GOLDEN / name
        if not golden_path.exists():
            golden_path.write_text(actual, encoding="utf-8")
        expected = golden_path.read_text(encoding="utf-8")
        assert actual == expected
